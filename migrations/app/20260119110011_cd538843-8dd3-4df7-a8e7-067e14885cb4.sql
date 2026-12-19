-- Create providers table with text id to match services.provider_id
CREATE TABLE public.providers (
  id text NOT NULL PRIMARY KEY,
  name text NOT NULL,
  api_url text NOT NULL,
  api_key text NOT NULL,
  is_active boolean DEFAULT true,
  created_at timestamp with time zone NOT NULL DEFAULT now(),
  updated_at timestamp with time zone NOT NULL DEFAULT now()
);

-- Enable RLS
ALTER TABLE public.providers ENABLE ROW LEVEL SECURITY;

-- Add foreign key from services to providers
ALTER TABLE public.services 
ADD CONSTRAINT services_provider_id_fkey 
FOREIGN KEY (provider_id) REFERENCES public.providers(id);

-- Create trigger for updated_at
CREATE TRIGGER update_providers_updated_at
BEFORE UPDATE ON public.providers
FOR EACH ROW
EXECUTE FUNCTION public.update_updated_at_column();