-- Fix combo_services RLS: make public viewing policy PERMISSIVE
DROP POLICY IF EXISTS "Anyone can view active combos" ON combo_services;

CREATE POLICY "Anyone can view active combos" 
ON combo_services 
FOR SELECT 
TO authenticated, anon
USING (is_active = true);

-- Also fix combo_service_items for consistent public access
DROP POLICY IF EXISTS "Anyone can view combo items of active combos" ON combo_service_items;

CREATE POLICY "Anyone can view combo items of active combos"
ON combo_service_items
FOR SELECT
TO authenticated, anon
USING (EXISTS (
  SELECT 1 FROM combo_services 
  WHERE combo_services.id = combo_service_items.combo_id 
  AND combo_services.is_active = true
));