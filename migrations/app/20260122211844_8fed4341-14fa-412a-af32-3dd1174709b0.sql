-- Drop existing foreign key constraint
ALTER TABLE public.orders DROP CONSTRAINT IF EXISTS orders_service_id_fkey;

-- Re-add foreign key with ON DELETE SET NULL to allow service deletion
ALTER TABLE public.orders 
ADD CONSTRAINT orders_service_id_fkey 
FOREIGN KEY (service_id) 
REFERENCES public.services(id) 
ON DELETE SET NULL;

-- Make service_id nullable so it can be set to NULL when service is deleted
ALTER TABLE public.orders ALTER COLUMN service_id DROP NOT NULL;