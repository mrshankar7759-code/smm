-- Add new editable fields for service specifications
ALTER TABLE public.services 
ADD COLUMN IF NOT EXISTS start_time text DEFAULT '0-1 HR',
ADD COLUMN IF NOT EXISTS refill text DEFAULT 'No Refill',
ADD COLUMN IF NOT EXISTS cancel_allowed text DEFAULT 'No',
ADD COLUMN IF NOT EXISTS drop_type text DEFAULT 'Non-Drop';