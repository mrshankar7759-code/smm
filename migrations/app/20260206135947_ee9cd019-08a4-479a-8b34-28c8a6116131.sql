-- Create broadcast_emails table to store broadcast history
CREATE TABLE public.broadcast_emails (
  id UUID NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  subject TEXT NOT NULL,
  heading TEXT NOT NULL,
  content TEXT NOT NULL,
  email_type TEXT NOT NULL DEFAULT 'general',
  cta_text TEXT,
  cta_url TEXT,
  total_sent INTEGER NOT NULL DEFAULT 0,
  sent_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  sent_by UUID NOT NULL
);

-- Enable Row Level Security
ALTER TABLE public.broadcast_emails ENABLE ROW LEVEL SECURITY;

-- Only admins can insert broadcast emails
CREATE POLICY "Admins can insert broadcast emails"
ON public.broadcast_emails
FOR INSERT
WITH CHECK (has_role(auth.uid(), 'admin'::app_role));

-- Only admins can view broadcast emails
CREATE POLICY "Admins can view broadcast emails"
ON public.broadcast_emails
FOR SELECT
USING (has_role(auth.uid(), 'admin'::app_role));

-- Only admins can update broadcast emails
CREATE POLICY "Admins can update broadcast emails"
ON public.broadcast_emails
FOR UPDATE
USING (has_role(auth.uid(), 'admin'::app_role));

-- Only admins can delete broadcast emails
CREATE POLICY "Admins can delete broadcast emails"
ON public.broadcast_emails
FOR DELETE
USING (has_role(auth.uid(), 'admin'::app_role));