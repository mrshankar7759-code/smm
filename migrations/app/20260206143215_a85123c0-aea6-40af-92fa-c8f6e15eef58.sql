-- Create email_types table for customizable email categories
CREATE TABLE public.email_types (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name VARCHAR(100) NOT NULL,
  value VARCHAR(50) UNIQUE NOT NULL,
  icon VARCHAR(10) DEFAULT '📧',
  color VARCHAR(50) DEFAULT 'bg-blue-500',
  is_active BOOLEAN DEFAULT true,
  sort_order INTEGER DEFAULT 0,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT now()
);

-- Enable RLS
ALTER TABLE public.email_types ENABLE ROW LEVEL SECURITY;

-- Admin can manage all email types
CREATE POLICY "Admins can manage email types"
ON public.email_types
FOR ALL
USING (has_role(auth.uid(), 'admin'::app_role))
WITH CHECK (has_role(auth.uid(), 'admin'::app_role));

-- Anyone authenticated can view active email types (for dropdown display)
CREATE POLICY "Anyone can view active email types"
ON public.email_types
FOR SELECT
USING (is_active = true);

-- Insert default email types
INSERT INTO public.email_types (name, value, icon, color, sort_order) VALUES
  ('New Feature', 'announcement', '🚀', 'bg-blue-500', 1),
  ('Maintenance', 'maintenance', '🔧', 'bg-amber-500', 2),
  ('New Service', 'service_launch', '⭐', 'bg-purple-500', 3),
  ('General Update', 'general', '📢', 'bg-green-500', 4),
  ('Special Offer', 'promo', '🎁', 'bg-pink-500', 5),
  ('Security Alert', 'security', '🔐', 'bg-red-500', 6);