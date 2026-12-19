-- Create combo_services table (Admin-defined bundles)
CREATE TABLE public.combo_services (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  name text NOT NULL,
  platform text NOT NULL,
  provider_id text REFERENCES public.providers(id),
  description text,
  icon text DEFAULT 'rocket',
  color text DEFAULT 'violet',
  is_active boolean DEFAULT true,
  sort_order integer DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Create combo_service_items table (Bundle components with default drip)
CREATE TABLE public.combo_service_items (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  combo_id uuid NOT NULL REFERENCES public.combo_services(id) ON DELETE CASCADE,
  service_id uuid NOT NULL REFERENCES public.services(id) ON DELETE CASCADE,
  engagement_type text NOT NULL,
  ratio_percent decimal(6,3) NOT NULL DEFAULT 100.000,
  is_base boolean DEFAULT false,
  default_drip_qty_per_run integer DEFAULT 100,
  default_drip_interval integer DEFAULT 30,
  default_drip_interval_unit text DEFAULT 'minutes',
  sort_order integer DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Create combo_orders table (Parent order tracking)
CREATE TABLE public.combo_orders (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  combo_order_number serial,
  user_id uuid NOT NULL,
  combo_service_id uuid NOT NULL REFERENCES public.combo_services(id),
  link text NOT NULL,
  base_quantity integer NOT NULL,
  total_price decimal NOT NULL,
  status text DEFAULT 'pending',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Create combo_order_items table (Links to individual orders)
CREATE TABLE public.combo_order_items (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  combo_order_id uuid NOT NULL REFERENCES public.combo_orders(id) ON DELETE CASCADE,
  order_id uuid NOT NULL REFERENCES public.orders(id) ON DELETE CASCADE,
  engagement_type text NOT NULL,
  quantity integer NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Create user_combo_templates table (User saved templates)
CREATE TABLE public.user_combo_templates (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id uuid NOT NULL,
  combo_service_id uuid NOT NULL REFERENCES public.combo_services(id) ON DELETE CASCADE,
  name text NOT NULL,
  custom_settings jsonb DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Enable RLS on all tables
ALTER TABLE public.combo_services ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.combo_service_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.combo_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.combo_order_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_combo_templates ENABLE ROW LEVEL SECURITY;

-- combo_services policies
CREATE POLICY "Anyone can view active combos" 
  ON public.combo_services FOR SELECT 
  USING (is_active = true);

CREATE POLICY "Admins can manage combos" 
  ON public.combo_services FOR ALL 
  USING (has_role(auth.uid(), 'admin'));

-- combo_service_items policies
CREATE POLICY "Anyone can view combo items of active combos" 
  ON public.combo_service_items FOR SELECT 
  USING (EXISTS (SELECT 1 FROM public.combo_services WHERE id = combo_id AND is_active = true));

CREATE POLICY "Admins can view all combo items" 
  ON public.combo_service_items FOR SELECT 
  USING (has_role(auth.uid(), 'admin'));

CREATE POLICY "Admins can manage combo items" 
  ON public.combo_service_items FOR ALL 
  USING (has_role(auth.uid(), 'admin'));

-- combo_orders policies
CREATE POLICY "Users can view own combo orders" 
  ON public.combo_orders FOR SELECT 
  USING (auth.uid() = user_id);

CREATE POLICY "Users can create combo orders" 
  ON public.combo_orders FOR INSERT 
  WITH CHECK (auth.uid() = user_id);

CREATE POLICY "Users can update own combo orders" 
  ON public.combo_orders FOR UPDATE 
  USING (auth.uid() = user_id);

CREATE POLICY "Admins can view all combo orders" 
  ON public.combo_orders FOR SELECT 
  USING (has_role(auth.uid(), 'admin'));

-- combo_order_items policies
CREATE POLICY "Users can view own combo order items" 
  ON public.combo_order_items FOR SELECT 
  USING (EXISTS (SELECT 1 FROM public.combo_orders WHERE id = combo_order_id AND user_id = auth.uid()));

CREATE POLICY "Users can create combo order items" 
  ON public.combo_order_items FOR INSERT 
  WITH CHECK (EXISTS (SELECT 1 FROM public.combo_orders WHERE id = combo_order_id AND user_id = auth.uid()));

CREATE POLICY "Admins can view all combo order items" 
  ON public.combo_order_items FOR SELECT 
  USING (has_role(auth.uid(), 'admin'));

-- user_combo_templates policies
CREATE POLICY "Users can manage own templates" 
  ON public.user_combo_templates FOR ALL 
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

-- Add indexes for performance
CREATE INDEX idx_combo_services_platform ON public.combo_services(platform);
CREATE INDEX idx_combo_services_provider ON public.combo_services(provider_id);
CREATE INDEX idx_combo_service_items_combo ON public.combo_service_items(combo_id);
CREATE INDEX idx_combo_orders_user ON public.combo_orders(user_id);
CREATE INDEX idx_combo_orders_status ON public.combo_orders(status);
CREATE INDEX idx_combo_order_items_combo_order ON public.combo_order_items(combo_order_id);
CREATE INDEX idx_user_combo_templates_user ON public.user_combo_templates(user_id);

-- Add updated_at trigger for combo_services
CREATE TRIGGER update_combo_services_updated_at
  BEFORE UPDATE ON public.combo_services
  FOR EACH ROW
  EXECUTE FUNCTION public.update_updated_at_column();

-- Add updated_at trigger for combo_orders
CREATE TRIGGER update_combo_orders_updated_at
  BEFORE UPDATE ON public.combo_orders
  FOR EACH ROW
  EXECUTE FUNCTION public.update_updated_at_column();