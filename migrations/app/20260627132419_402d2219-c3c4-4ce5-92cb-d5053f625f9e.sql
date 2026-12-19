
-- Add a stable integer code that external SMM reseller panels can use as the "service" id.
CREATE SEQUENCE IF NOT EXISTS public.services_public_code_seq START 1000;

ALTER TABLE public.services
  ADD COLUMN IF NOT EXISTS public_code integer UNIQUE;

-- Backfill existing rows
UPDATE public.services
SET public_code = nextval('public.services_public_code_seq')
WHERE public_code IS NULL;

-- Auto-assign on insert
ALTER TABLE public.services
  ALTER COLUMN public_code SET DEFAULT nextval('public.services_public_code_seq');

ALTER TABLE public.services
  ALTER COLUMN public_code SET NOT NULL;

CREATE INDEX IF NOT EXISTS services_public_code_idx ON public.services(public_code);
