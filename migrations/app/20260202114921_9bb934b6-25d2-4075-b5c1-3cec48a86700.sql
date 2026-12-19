-- Add service_id column to user_speed_templates for service-specific templates
ALTER TABLE public.user_speed_templates 
ADD COLUMN service_id UUID REFERENCES public.services(id) ON DELETE SET NULL;

-- Add index for faster lookups
CREATE INDEX idx_user_speed_templates_service_id ON public.user_speed_templates(service_id);