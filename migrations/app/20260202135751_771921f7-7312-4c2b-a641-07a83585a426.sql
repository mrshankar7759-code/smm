-- Create drip_run_logs table to track individual drip run progress
CREATE TABLE public.drip_run_logs (
  id UUID NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  order_id UUID NOT NULL REFERENCES public.orders(id) ON DELETE CASCADE,
  run_number INTEGER NOT NULL DEFAULT 1,
  quantity_sent INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending',
  provider_response JSONB,
  error_message TEXT,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  started_at TIMESTAMP WITH TIME ZONE,
  completed_at TIMESTAMP WITH TIME ZONE
);

-- Add index for faster lookups
CREATE INDEX idx_drip_run_logs_order_id ON public.drip_run_logs(order_id);
CREATE INDEX idx_drip_run_logs_status ON public.drip_run_logs(status);

-- Enable RLS
ALTER TABLE public.drip_run_logs ENABLE ROW LEVEL SECURITY;

-- Users can view logs for their own orders
CREATE POLICY "Users can view own drip run logs"
  ON public.drip_run_logs
  FOR SELECT
  USING (
    EXISTS (
      SELECT 1 FROM public.orders
      WHERE orders.id = drip_run_logs.order_id
      AND orders.user_id = auth.uid()
    )
  );

-- Admins can view all logs
CREATE POLICY "Admins can view all drip run logs"
  ON public.drip_run_logs
  FOR SELECT
  USING (has_role(auth.uid(), 'admin'::app_role));

-- Service role can insert/update (for edge functions)
CREATE POLICY "Service role can manage drip run logs"
  ON public.drip_run_logs
  FOR ALL
  USING (true)
  WITH CHECK (true);

-- Add comment for documentation
COMMENT ON TABLE public.drip_run_logs IS 'Tracks individual drip-feed run progress for debugging and user visibility';