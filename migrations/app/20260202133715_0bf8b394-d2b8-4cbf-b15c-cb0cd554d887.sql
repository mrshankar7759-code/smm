-- Add column to store quantity per run for drip-feed orders
ALTER TABLE public.orders
ADD COLUMN IF NOT EXISTS drip_quantity_per_run integer;

-- Update order_templates too for consistency
ALTER TABLE public.order_templates
ADD COLUMN IF NOT EXISTS drip_quantity_per_run integer;