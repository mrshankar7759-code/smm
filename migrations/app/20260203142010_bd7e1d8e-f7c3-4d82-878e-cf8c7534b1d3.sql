-- Create site_content table for managing all editable content
CREATE TABLE public.site_content (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  key text NOT NULL UNIQUE,
  value text NOT NULL,
  label text NOT NULL,
  category text NOT NULL DEFAULT 'general',
  description text,
  created_at timestamp with time zone NOT NULL DEFAULT now(),
  updated_at timestamp with time zone NOT NULL DEFAULT now()
);

-- Enable RLS
ALTER TABLE public.site_content ENABLE ROW LEVEL SECURITY;

-- Anyone can read content
CREATE POLICY "Anyone can view site content" 
ON public.site_content 
FOR SELECT 
USING (true);

-- Only admins can manage content
CREATE POLICY "Admins can manage site content" 
ON public.site_content 
FOR ALL 
USING (has_role(auth.uid(), 'admin'::app_role))
WITH CHECK (has_role(auth.uid(), 'admin'::app_role));

-- Add trigger for updated_at
CREATE TRIGGER update_site_content_updated_at
BEFORE UPDATE ON public.site_content
FOR EACH ROW
EXECUTE FUNCTION public.update_updated_at_column();

-- Insert default content values
INSERT INTO public.site_content (key, value, label, category, description) VALUES
-- Order Page Content
('order_banner_title', 'Want Natural Delivery?', 'Banner Title', 'order_page', 'Drip feed banner heading'),
('order_banner_subtitle', 'Use Quick Drip-Feed for gradual, natural growth', 'Banner Subtitle', 'order_page', 'Drip feed banner description'),
('order_button_text', 'ORDER NOW', 'Order Button Text', 'order_page', 'Submit order button text'),
('order_total_label', 'Total', 'Total Label', 'order_page', 'Total price label'),

-- Service Specs Labels
('spec_start_time', 'Start Time', 'Start Time Label', 'service_specs', 'Time to start delivery'),
('spec_speed', 'Speed', 'Speed Label', 'service_specs', 'Delivery speed'),
('spec_refill', 'Refill', 'Refill Label', 'service_specs', 'Refill availability'),
('spec_cancel', 'Cancel', 'Cancel Label', 'service_specs', 'Cancellation policy'),
('spec_drop', 'Drop', 'Drop Label', 'service_specs', 'Expected drop rate'),
('spec_quality', 'Quality', 'Quality Label', 'service_specs', 'Service quality level'),

-- Speed Values
('speed_instant', 'Instant', 'Instant Speed', 'speed_values', 'Fastest delivery'),
('speed_fast', 'Fast', 'Fast Speed', 'speed_values', 'Fast delivery'),
('speed_medium', 'Medium', 'Medium Speed', 'speed_values', 'Medium delivery'),
('speed_slow', 'Slow', 'Slow Speed', 'speed_values', 'Slow delivery'),

-- Quality Values
('quality_ultra', 'Ultra', 'Ultra Quality', 'quality_values', 'Best quality'),
('quality_premium', 'Premium', 'Premium Quality', 'quality_values', 'High quality'),
('quality_standard', 'Standard', 'Standard Quality', 'quality_values', 'Normal quality'),

-- Landing Page
('landing_hero_title', 'Grow Your Social Presence', 'Hero Title', 'landing_page', 'Main headline'),
('landing_hero_subtitle', 'Get real followers, likes, and views at the best prices', 'Hero Subtitle', 'landing_page', 'Hero description'),

-- Common Labels
('currency_symbol', '₹', 'Currency Symbol', 'common', 'Default currency symbol'),
('per_thousand', 'per 1000', 'Per Thousand Label', 'common', 'Pricing unit label');