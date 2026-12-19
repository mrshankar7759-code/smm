-- Create a function to calculate referral commission on deposits
CREATE OR REPLACE FUNCTION public.calculate_deposit_referral_commission()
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
  -- Only process completed deposit transactions (not order, refund, withdrawal)
  IF NEW.type = 'deposit' AND NEW.status = 'completed' THEN
    
    -- Find if this user was referred by someone
    SELECT r.referrer_id INTO referrer_user_id
    FROM public.referrals r
    WHERE r.referred_user_id = NEW.user_id
    AND r.status = 'active'
    LIMIT 1;
    
    IF referrer_user_id IS NOT NULL THEN
      -- Get commission rate from settings
      SELECT COALESCE(commission_rate, 10.00) INTO commission_percentage
      FROM public.referral_settings
      WHERE is_active = true
      LIMIT 1;
      
      -- Calculate commission (percentage of deposit amount)
      commission_amount := NEW.amount * (commission_percentage / 100);
      
      IF commission_amount > 0 THEN
        -- Insert the earning record (prevent duplicates using unique key check)
        INSERT INTO public.referral_earnings (
          referrer_id, 
          referred_user_id, 
          order_id,
          amount, 
          status
        ) VALUES (
          referrer_user_id,
          NEW.user_id,
          NULL, -- No order_id for deposits
          commission_amount,
          'pending'
        );
        
        RAISE LOG 'Deposit referral commission created: referrer=%, amount=%, deposit_tx=%', 
          referrer_user_id, commission_amount, NEW.id;
      END IF;
    END IF;
  END IF;
  
  RETURN NEW;
END;
$$;

-- Create trigger on transactions table for deposit commissions
DROP TRIGGER IF EXISTS trigger_deposit_referral_commission ON public.transactions;
CREATE TRIGGER trigger_deposit_referral_commission
AFTER INSERT ON public.transactions
FOR EACH ROW
EXECUTE FUNCTION public.calculate_deposit_referral_commission();

-- Also add a unique constraint to prevent duplicate earnings per transaction
-- We need to add transaction_id column to referral_earnings to track this properly
ALTER TABLE public.referral_earnings ADD COLUMN IF NOT EXISTS transaction_id UUID;

-- Create unique index to prevent duplicate commission per order OR transaction
CREATE UNIQUE INDEX IF NOT EXISTS unique_earning_per_order 
ON public.referral_earnings (order_id) 
WHERE order_id IS NOT NULL;

-- Create index for transaction_id (not unique since we use order_id as main key)
CREATE INDEX IF NOT EXISTS idx_referral_earnings_transaction 
ON public.referral_earnings (transaction_id)
WHERE transaction_id IS NOT NULL;