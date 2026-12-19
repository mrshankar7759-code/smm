-- Drop the existing foreign key constraint
ALTER TABLE public.services DROP CONSTRAINT IF EXISTS services_provider_id_fkey;

-- Recreate the foreign key with ON DELETE SET NULL
ALTER TABLE public.services
ADD CONSTRAINT services_provider_id_fkey
FOREIGN KEY (provider_id) REFERENCES public.providers(id)
ON DELETE SET NULL;