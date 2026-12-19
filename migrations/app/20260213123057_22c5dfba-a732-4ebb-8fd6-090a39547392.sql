
ALTER TABLE public.combo_services DROP CONSTRAINT combo_services_provider_id_fkey;
ALTER TABLE public.combo_services ADD CONSTRAINT combo_services_provider_id_fkey FOREIGN KEY (provider_id) REFERENCES public.providers(id) ON DELETE SET NULL;
