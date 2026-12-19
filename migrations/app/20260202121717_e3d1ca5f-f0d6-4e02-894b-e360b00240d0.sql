-- Add quantity_per_interval column to user_speed_templates
ALTER TABLE user_speed_templates 
ADD COLUMN quantity_per_interval integer DEFAULT 100;

-- Migrate existing data: convert runs to a reasonable quantity (default 100)
UPDATE user_speed_templates 
SET quantity_per_interval = 100 
WHERE quantity_per_interval IS NULL;