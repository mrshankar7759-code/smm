-- Add currency column to profiles table
ALTER TABLE public.profiles 
ADD COLUMN IF NOT EXISTS currency TEXT DEFAULT 'USD';

-- Create currency_settings table for supported currencies
CREATE TABLE public.currency_settings (
  code TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  symbol TEXT NOT NULL,
  rate_to_usd NUMERIC NOT NULL DEFAULT 1.0,
  is_active BOOLEAN DEFAULT true,
  sort_order INTEGER DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT now()
);

-- Enable RLS
ALTER TABLE public.currency_settings ENABLE ROW LEVEL SECURITY;

-- Everyone can view active currencies
CREATE POLICY "Anyone can view active currencies" ON public.currency_settings
  FOR SELECT USING (is_active = true);

-- Admins can manage currencies
CREATE POLICY "Admins can manage currencies" ON public.currency_settings
  FOR ALL USING (has_role(auth.uid(), 'admin'::app_role));

-- Insert default currencies
INSERT INTO public.currency_settings (code, name, symbol, rate_to_usd, sort_order) VALUES
('USD', 'US Dollar', '$', 1.0, 1),
('EUR', 'Euro', '€', 0.92, 2),
('GBP', 'British Pound', '£', 0.79, 3),
('INR', 'Indian Rupee', '₹', 83.50, 4),
('BDT', 'Bangladeshi Taka', '৳', 110.0, 5),
('PKR', 'Pakistani Rupee', '₨', 278.0, 6),
('AED', 'UAE Dirham', 'د.إ', 3.67, 7),
('SAR', 'Saudi Riyal', 'ر.س', 3.75, 8),
('IDR', 'Indonesian Rupiah', 'Rp', 15500.0, 9),
('MYR', 'Malaysian Ringgit', 'RM', 4.47, 10),
('PHP', 'Philippine Peso', '₱', 55.50, 11),
('NGN', 'Nigerian Naira', '₦', 1550.0, 12),
('BRL', 'Brazilian Real', 'R$', 4.97, 13),
('RUB', 'Russian Ruble', '₽', 89.0, 14),
('TRY', 'Turkish Lira', '₺', 32.0, 15);