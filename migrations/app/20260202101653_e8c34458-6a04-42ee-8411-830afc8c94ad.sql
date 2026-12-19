-- Drop existing trigger and function
DROP TRIGGER IF EXISTS create_referral_code_on_profile ON profiles;
DROP FUNCTION IF EXISTS create_referral_code_for_user();

-- Create new function that uses user's name for referral code
CREATE OR REPLACE FUNCTION create_referral_code_for_user()
RETURNS TRIGGER AS $$
DECLARE
  base_code TEXT;
  final_code TEXT;
  counter INTEGER := 0;
BEGIN
  -- Get the user's name and create a clean code from it
  -- Remove spaces, special chars, convert to uppercase
  base_code := UPPER(REGEXP_REPLACE(COALESCE(NEW.full_name, 'USER'), '[^A-Za-z0-9]', '', 'g'));
  
  -- If name is empty or too short, use first part of email
  IF LENGTH(base_code) < 3 THEN
    base_code := UPPER(REGEXP_REPLACE(SPLIT_PART(COALESCE(NEW.email, 'USER'), '@', 1), '[^A-Za-z0-9]', '', 'g'));
  END IF;
  
  -- Limit to first 10 characters
  base_code := LEFT(base_code, 10);
  
  -- Start with the base code
  final_code := base_code;
  
  -- Check if code exists, if so add number suffix
  WHILE EXISTS (SELECT 1 FROM referral_codes WHERE code = final_code) LOOP
    counter := counter + 1;
    final_code := base_code || counter::TEXT;
  END LOOP;
  
  -- Insert the referral code
  INSERT INTO referral_codes (user_id, code)
  VALUES (NEW.user_id, final_code);
  
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public;

-- Recreate trigger
CREATE TRIGGER create_referral_code_on_profile
AFTER INSERT ON profiles
FOR EACH ROW
EXECUTE FUNCTION create_referral_code_for_user();

-- Update existing random codes to use user names
DO $$
DECLARE
  r RECORD;
  base_code TEXT;
  final_code TEXT;
  counter INTEGER;
BEGIN
  FOR r IN 
    SELECT rc.id, rc.user_id, rc.code, p.full_name, p.email 
    FROM referral_codes rc
    JOIN profiles p ON p.user_id = rc.user_id
    WHERE rc.code ~ '^[A-Z0-9]{6,8}$'  -- Matches random-looking codes
  LOOP
    base_code := UPPER(REGEXP_REPLACE(COALESCE(r.full_name, 'USER'), '[^A-Za-z0-9]', '', 'g'));
    
    IF LENGTH(base_code) < 3 THEN
      base_code := UPPER(REGEXP_REPLACE(SPLIT_PART(COALESCE(r.email, 'USER'), '@', 1), '[^A-Za-z0-9]', '', 'g'));
    END IF;
    
    base_code := LEFT(base_code, 10);
    final_code := base_code;
    counter := 0;
    
    WHILE EXISTS (SELECT 1 FROM referral_codes WHERE code = final_code AND id != r.id) LOOP
      counter := counter + 1;
      final_code := base_code || counter::TEXT;
    END LOOP;
    
    UPDATE referral_codes SET code = final_code WHERE id = r.id;
  END LOOP;
END $$;