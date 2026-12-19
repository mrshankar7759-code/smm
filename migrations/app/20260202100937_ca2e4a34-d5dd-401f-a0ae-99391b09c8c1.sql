-- Referral Codes Table - Stores unique referral codes for each user
CREATE TABLE public.referral_codes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  code VARCHAR(20) NOT NULL UNIQUE,
  visits INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  UNIQUE(user_id)
);

-- Referrals Table - Links referrers to referred users
CREATE TABLE public.referrals (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  referrer_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  referred_user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  status VARCHAR(20) NOT NULL DEFAULT 'pending',
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  UNIQUE(referred_user_id)
);

-- Referral Earnings Table - Tracks commissions earned
CREATE TABLE public.referral_earnings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  referrer_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  referred_user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  order_id UUID REFERENCES public.orders(id) ON DELETE SET NULL,
  amount DECIMAL(10,2) NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'pending',
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

-- Referral Payouts Table - Tracks payout requests
CREATE TABLE public.referral_payouts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  amount DECIMAL(10,2) NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'pending',
  payment_method VARCHAR(50),
  payment_details JSONB,
  processed_at TIMESTAMP WITH TIME ZONE,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

-- Referral Settings Table - Admin configurable settings
CREATE TABLE public.referral_settings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  commission_rate DECIMAL(5,2) NOT NULL DEFAULT 10.00,
  minimum_payout DECIMAL(10,2) NOT NULL DEFAULT 10.00,
  is_active BOOLEAN NOT NULL DEFAULT true,
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

-- Enable RLS on all tables
ALTER TABLE public.referral_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.referrals ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.referral_earnings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.referral_payouts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.referral_settings ENABLE ROW LEVEL SECURITY;

-- RLS Policies for referral_codes
CREATE POLICY "Users can view own referral code"
ON public.referral_codes FOR SELECT
USING (auth.uid() = user_id);

CREATE POLICY "Users can insert own referral code"
ON public.referral_codes FOR INSERT
WITH CHECK (auth.uid() = user_id);

CREATE POLICY "Anyone can increment visits by code"
ON public.referral_codes FOR UPDATE
USING (true)
WITH CHECK (true);

CREATE POLICY "Admins can view all referral codes"
ON public.referral_codes FOR SELECT
USING (has_role(auth.uid(), 'admin'::app_role));

-- RLS Policies for referrals
CREATE POLICY "Users can view own referrals as referrer"
ON public.referrals FOR SELECT
USING (auth.uid() = referrer_id);

CREATE POLICY "Users can view if they were referred"
ON public.referrals FOR SELECT
USING (auth.uid() = referred_user_id);

CREATE POLICY "System can insert referrals"
ON public.referrals FOR INSERT
WITH CHECK (auth.uid() = referred_user_id);

CREATE POLICY "Admins can view all referrals"
ON public.referrals FOR SELECT
USING (has_role(auth.uid(), 'admin'::app_role));

CREATE POLICY "Admins can update referrals"
ON public.referrals FOR UPDATE
USING (has_role(auth.uid(), 'admin'::app_role));

-- RLS Policies for referral_earnings
CREATE POLICY "Users can view own earnings"
ON public.referral_earnings FOR SELECT
USING (auth.uid() = referrer_id);

CREATE POLICY "Admins can view all earnings"
ON public.referral_earnings FOR SELECT
USING (has_role(auth.uid(), 'admin'::app_role));

CREATE POLICY "Admins can insert earnings"
ON public.referral_earnings FOR INSERT
WITH CHECK (has_role(auth.uid(), 'admin'::app_role));

CREATE POLICY "Admins can update earnings"
ON public.referral_earnings FOR UPDATE
USING (has_role(auth.uid(), 'admin'::app_role));

-- RLS Policies for referral_payouts
CREATE POLICY "Users can view own payouts"
ON public.referral_payouts FOR SELECT
USING (auth.uid() = user_id);

CREATE POLICY "Users can insert own payout requests"
ON public.referral_payouts FOR INSERT
WITH CHECK (auth.uid() = user_id);

CREATE POLICY "Admins can view all payouts"
ON public.referral_payouts FOR SELECT
USING (has_role(auth.uid(), 'admin'::app_role));

CREATE POLICY "Admins can update payouts"
ON public.referral_payouts FOR UPDATE
USING (has_role(auth.uid(), 'admin'::app_role));

-- RLS Policies for referral_settings
CREATE POLICY "Anyone authenticated can view settings"
ON public.referral_settings FOR SELECT
USING (auth.uid() IS NOT NULL);

CREATE POLICY "Admins can manage settings"
ON public.referral_settings FOR ALL
USING (has_role(auth.uid(), 'admin'::app_role))
WITH CHECK (has_role(auth.uid(), 'admin'::app_role));

-- Insert default settings
INSERT INTO public.referral_settings (commission_rate, minimum_payout, is_active)
VALUES (10.00, 10.00, true);

-- Function to generate unique referral code
CREATE OR REPLACE FUNCTION public.generate_referral_code()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  new_code VARCHAR(20);
  code_exists BOOLEAN;
BEGIN
  LOOP
    -- Generate a random 8-character alphanumeric code
    new_code := upper(substring(md5(random()::text || clock_timestamp()::text) from 1 for 8));
    
    -- Check if code already exists
    SELECT EXISTS(SELECT 1 FROM public.referral_codes WHERE code = new_code) INTO code_exists;
    
    EXIT WHEN NOT code_exists;
  END LOOP;
  
  -- Insert the referral code for the new user
  INSERT INTO public.referral_codes (user_id, code)
  VALUES (NEW.id, new_code)
  ON CONFLICT (user_id) DO NOTHING;
  
  RETURN NEW;
END;
$$;

-- Trigger to auto-generate referral code on user creation
CREATE TRIGGER on_auth_user_created_generate_referral_code
  AFTER INSERT ON auth.users
  FOR EACH ROW
  EXECUTE FUNCTION public.generate_referral_code();

-- Function to calculate and create referral earnings when order is placed
CREATE OR REPLACE FUNCTION public.calculate_referral_commission()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  referrer_user_id UUID;
  commission_percentage DECIMAL(5,2);
  commission_amount DECIMAL(10,2);
BEGIN
  -- Only process when order status changes to 'completed' or 'processing'
  IF NEW.status IN ('completed', 'processing', 'in_progress') AND 
     (OLD.status IS NULL OR OLD.status NOT IN ('completed', 'processing', 'in_progress')) THEN
    
    -- Find if this user was referred by someone
    SELECT r.referrer_id INTO referrer_user_id
    FROM public.referrals r
    WHERE r.referred_user_id = NEW.user_id
    AND r.status = 'active';
    
    IF referrer_user_id IS NOT NULL THEN
      -- Get commission rate from settings
      SELECT COALESCE(commission_rate, 10.00) INTO commission_percentage
      FROM public.referral_settings
      WHERE is_active = true
      LIMIT 1;
      
      -- Calculate commission (percentage of order price)
      commission_amount := NEW.price * (commission_percentage / 100);
      
      -- Check if we already recorded earnings for this order
      IF NOT EXISTS (
        SELECT 1 FROM public.referral_earnings 
        WHERE order_id = NEW.id AND referrer_id = referrer_user_id
      ) THEN
        -- Insert the earning record
        INSERT INTO public.referral_earnings (
          referrer_id, 
          referred_user_id, 
          order_id, 
          amount, 
          status
        ) VALUES (
          referrer_user_id,
          NEW.user_id,
          NEW.id,
          commission_amount,
          'pending'
        );
      END IF;
    END IF;
  END IF;
  
  RETURN NEW;
END;
$$;

-- Trigger on orders to calculate commission
CREATE TRIGGER on_order_completed_calculate_commission
  AFTER INSERT OR UPDATE ON public.orders
  FOR EACH ROW
  EXECUTE FUNCTION public.calculate_referral_commission();