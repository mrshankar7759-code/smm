-- Create user_speed_templates table for custom drip-feed presets
CREATE TABLE public.user_speed_templates (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL,
  name TEXT NOT NULL,
  runs INTEGER NOT NULL DEFAULT 5,
  interval_value INTEGER NOT NULL DEFAULT 30,
  interval_unit TEXT NOT NULL DEFAULT 'minutes',
  icon TEXT DEFAULT 'zap',
  color TEXT DEFAULT 'primary',
  is_default BOOLEAN DEFAULT false,
  sort_order INTEGER DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT now(),
  updated_at TIMESTAMPTZ DEFAULT now()
);

-- Enable Row Level Security
ALTER TABLE public.user_speed_templates ENABLE ROW LEVEL SECURITY;

-- RLS Policies for user-specific access
CREATE POLICY "Users can view own templates"
  ON public.user_speed_templates FOR SELECT
  USING (auth.uid() = user_id);

CREATE POLICY "Users can insert own templates"  
  ON public.user_speed_templates FOR INSERT
  WITH CHECK (auth.uid() = user_id);

CREATE POLICY "Users can update own templates"
  ON public.user_speed_templates FOR UPDATE
  USING (auth.uid() = user_id);

CREATE POLICY "Users can delete own templates"
  ON public.user_speed_templates FOR DELETE
  USING (auth.uid() = user_id);

-- Create trigger for automatic timestamp updates
CREATE TRIGGER update_user_speed_templates_updated_at
  BEFORE UPDATE ON public.user_speed_templates
  FOR EACH ROW
  EXECUTE FUNCTION public.update_updated_at_column();