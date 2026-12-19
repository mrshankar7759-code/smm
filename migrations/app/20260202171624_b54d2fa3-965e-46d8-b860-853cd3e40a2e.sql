-- Create a function to handle referral linking on user creation
-- This runs as the service role so it can insert into referrals table

CREATE OR REPLACE FUNCTION public.handle_new_user_referral()
RETURNS TRIGGER AS $$
DECLARE
  referrer_code_record RECORD;
  referrer_code_value TEXT;
BEGIN
  -- Check if the user has a referrer code in their metadata
  referrer_code_value := NEW.raw_user_meta_data->>'referrer_code';
  
  IF referrer_code_value IS NOT NULL AND referrer_code_value != '' THEN
    -- Find the referrer by code
    SELECT * INTO referrer_code_record 
    FROM public.referral_codes 
    WHERE code = UPPER(referrer_code_value)
    LIMIT 1;
    
    IF FOUND AND referrer_code_record.user_id != NEW.id THEN
      -- Create the referral relationship
      INSERT INTO public.referrals (referrer_id, referred_user_id, status)
      VALUES (referrer_code_record.user_id, NEW.id, 'active')
      ON CONFLICT DO NOTHING;
      
      RAISE LOG 'Created referral: referrer=%, referred=%', referrer_code_record.user_id, NEW.id;
    END IF;
  END IF;
  
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public;

-- Create trigger on auth.users (runs after user is created)
DROP TRIGGER IF EXISTS on_auth_user_created_referral ON auth.users;
CREATE TRIGGER on_auth_user_created_referral
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_new_user_referral();

-- Also create a function to automatically create referral earnings when an order is completed
-- This function will be called by the check-order-status function or a trigger

CREATE OR REPLACE FUNCTION public.create_referral_earning(
  p_order_id UUID,
  p_user_id UUID,
  p_order_amount NUMERIC
)
RETURNS VOID AS $$
DECLARE
  referrer_id_found UUID;
  commission_rate_found NUMERIC;
  commission_amount NUMERIC;
BEGIN
  -- Check if user was referred by someone
  SELECT referrer_id INTO referrer_id_found
  FROM public.referrals
  WHERE referred_user_id = p_user_id AND status = 'active'
  LIMIT 1;
  
  IF referrer_id_found IS NOT NULL THEN
    -- Get the commission rate from settings
    SELECT commission_rate INTO commission_rate_found
    FROM public.referral_settings
    WHERE is_active = true
    LIMIT 1;
    
    IF commission_rate_found IS NULL THEN
      commission_rate_found := 10; -- Default 10%
    END IF;
    
    -- Calculate commission
    commission_amount := (p_order_amount * commission_rate_found) / 100;
    
    IF commission_amount > 0 THEN
      -- Create referral earning (only if not already exists for this order)
      INSERT INTO public.referral_earnings (referrer_id, referred_user_id, order_id, amount, status)
      VALUES (referrer_id_found, p_user_id, p_order_id, commission_amount, 'pending')
      ON CONFLICT DO NOTHING;
      
      RAISE LOG 'Created referral earning: referrer=%, amount=%', referrer_id_found, commission_amount;
    END IF;
  END IF;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public;

-- Add a unique constraint to prevent duplicate earnings per order
ALTER TABLE public.referral_earnings 
ADD CONSTRAINT unique_order_earning UNIQUE (order_id);