-- First drop the partially created column and index if exists
DROP INDEX IF EXISTS orders_order_number_idx;
ALTER TABLE public.orders DROP COLUMN IF EXISTS order_number;

-- Add column as INTEGER first (without SERIAL to avoid auto-defaults)
ALTER TABLE public.orders ADD COLUMN order_number INTEGER;

-- Backfill existing orders with sequential numbers based on created_at
WITH numbered_orders AS (
  SELECT id, ROW_NUMBER() OVER (ORDER BY created_at ASC) as seq
  FROM public.orders
)
UPDATE public.orders o
SET order_number = no.seq
FROM numbered_orders no
WHERE o.id = no.id;

-- Now create unique index
CREATE UNIQUE INDEX orders_order_number_idx ON public.orders(order_number);

-- Create sequence for auto-increment
CREATE SEQUENCE IF NOT EXISTS orders_order_number_seq;

-- Set sequence to continue from max value
SELECT setval('orders_order_number_seq', GREATEST(COALESCE((SELECT MAX(order_number) FROM public.orders), 0), 1));

-- Set the column default to use the sequence
ALTER TABLE public.orders 
ALTER COLUMN order_number SET DEFAULT nextval('orders_order_number_seq');

-- Make column NOT NULL
ALTER TABLE public.orders 
ALTER COLUMN order_number SET NOT NULL;