-- Create drip_presets table for quick drip-feed ordering
CREATE TABLE public.drip_presets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  service_type TEXT NOT NULL DEFAULT 'views',
  quantity INTEGER NOT NULL,
  interval_value INTEGER NOT NULL,
  interval_unit TEXT NOT NULL DEFAULT 'minutes',
  icon TEXT DEFAULT 'zap',
  color TEXT DEFAULT 'blue',
  sort_order INTEGER DEFAULT 0,
  is_active BOOLEAN DEFAULT true,
  created_at TIMESTAMPTZ DEFAULT now()
);

-- Enable RLS
ALTER TABLE public.drip_presets ENABLE ROW LEVEL SECURITY;

-- System presets (user_id NULL) visible to all authenticated users
CREATE POLICY "System presets visible to authenticated users" ON public.drip_presets
  FOR SELECT USING (user_id IS NULL AND auth.uid() IS NOT NULL);

-- User can view their own presets
CREATE POLICY "Users can view own presets" ON public.drip_presets
  FOR SELECT USING (auth.uid() = user_id);

-- User can create their own presets
CREATE POLICY "Users can create own presets" ON public.drip_presets
  FOR INSERT WITH CHECK (auth.uid() = user_id);

-- User can update their own presets
CREATE POLICY "Users can update own presets" ON public.drip_presets
  FOR UPDATE USING (auth.uid() = user_id);

-- User can delete their own presets
CREATE POLICY "Users can delete own presets" ON public.drip_presets
  FOR DELETE USING (auth.uid() = user_id);

-- Insert System Presets (user_id NULL = system preset)
INSERT INTO public.drip_presets (user_id, name, service_type, quantity, interval_value, icon, color, sort_order) VALUES
-- Views Presets (as per user requirements)
(NULL, 'Slow & Safe', 'views', 110, 30, 'shield', 'blue', 1),
(NULL, 'Natural', 'views', 134, 25, 'trending-up', 'green', 2),
(NULL, 'Fast Growth', 'views', 160, 30, 'zap', 'orange', 3),
(NULL, 'Ultra Fast', 'views', 200, 20, 'rocket', 'red', 4),
(NULL, 'Steady', 'views', 100, 45, 'timer', 'purple', 5),
-- Likes Presets (as per user requirements)
(NULL, 'Gentle', 'likes', 10, 50, 'heart', 'pink', 1),
(NULL, 'Normal', 'likes', 15, 80, 'thumbs-up', 'blue', 2),
(NULL, 'Moderate', 'likes', 25, 60, 'trending-up', 'green', 3),
(NULL, 'Quick', 'likes', 40, 45, 'zap', 'orange', 4),
-- Followers Presets
(NULL, 'Safe', 'followers', 5, 60, 'shield', 'blue', 1),
(NULL, 'Natural', 'followers', 10, 45, 'users', 'green', 2),
(NULL, 'Fast', 'followers', 20, 30, 'zap', 'orange', 3),
-- Comments Presets
(NULL, 'Slow', 'comments', 5, 60, 'message-circle', 'blue', 1),
(NULL, 'Normal', 'comments', 10, 45, 'message-square', 'green', 2);