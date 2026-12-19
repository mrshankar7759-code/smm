-- Create storage bucket for broadcast media
INSERT INTO storage.buckets (id, name, public)
VALUES ('broadcast-media', 'broadcast-media', true)
ON CONFLICT (id) DO NOTHING;

-- Allow public read access to broadcast media
CREATE POLICY "Broadcast media publicly accessible"
ON storage.objects FOR SELECT
USING (bucket_id = 'broadcast-media');

-- Allow admins to upload broadcast media
CREATE POLICY "Admins can upload broadcast media"
ON storage.objects FOR INSERT
WITH CHECK (
  bucket_id = 'broadcast-media' 
  AND has_role(auth.uid(), 'admin'::app_role)
);

-- Allow admins to delete broadcast media
CREATE POLICY "Admins can delete broadcast media"
ON storage.objects FOR DELETE
USING (
  bucket_id = 'broadcast-media' 
  AND has_role(auth.uid(), 'admin'::app_role)
);