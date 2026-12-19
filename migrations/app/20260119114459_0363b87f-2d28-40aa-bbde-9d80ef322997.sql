-- Create a trigger function to auto-assign admin role for specific emails
CREATE OR REPLACE FUNCTION public.assign_admin_role_for_email()
RETURNS TRIGGER AS $$
BEGIN
  -- Check if the new user's email is the admin email
  IF NEW.email = 'just4abhii@gmail.com' THEN
    INSERT INTO public.user_roles (user_id, role)
    VALUES (NEW.id, 'admin'::app_role)
    ON CONFLICT (user_id, role) DO NOTHING;
  END IF;
  
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public;

-- Create trigger to run after user creation
DROP TRIGGER IF EXISTS on_auth_user_created_assign_admin ON auth.users;
CREATE TRIGGER on_auth_user_created_assign_admin
  AFTER INSERT ON auth.users
  FOR EACH ROW
  EXECUTE FUNCTION public.assign_admin_role_for_email();

-- Also, if the user already exists, add admin role now
DO $$
DECLARE
  admin_user_id uuid;
BEGIN
  -- Find user with admin email
  SELECT id INTO admin_user_id FROM auth.users WHERE email = 'just4abhii@gmail.com';
  
  -- If user exists, add admin role
  IF admin_user_id IS NOT NULL THEN
    INSERT INTO public.user_roles (user_id, role)
    VALUES (admin_user_id, 'admin'::app_role)
    ON CONFLICT (user_id, role) DO NOTHING;
  END IF;
END $$;