-- Create wallet withdrawal requests table
CREATE TABLE public.wallet_withdrawal_requests (
  id UUID NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id UUID NOT NULL,
  amount DECIMAL(10,2) NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'completed')),
  payment_method TEXT NOT NULL,
  payment_details JSONB,
  admin_notes TEXT,
  processed_at TIMESTAMP WITH TIME ZONE,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

-- Enable RLS
ALTER TABLE public.wallet_withdrawal_requests ENABLE ROW LEVEL SECURITY;

-- Users can view their own withdrawal requests
CREATE POLICY "Users can view their own withdrawal requests"
ON public.wallet_withdrawal_requests
FOR SELECT
USING (auth.uid() = user_id);

-- Users can create their own withdrawal requests
CREATE POLICY "Users can create their own withdrawal requests"
ON public.wallet_withdrawal_requests
FOR INSERT
WITH CHECK (auth.uid() = user_id);

-- Admins can view all withdrawal requests
CREATE POLICY "Admins can view all withdrawal requests"
ON public.wallet_withdrawal_requests
FOR SELECT
USING (public.has_role(auth.uid(), 'admin'::app_role));

-- Admins can update withdrawal requests (approve/reject)
CREATE POLICY "Admins can update withdrawal requests"
ON public.wallet_withdrawal_requests
FOR UPDATE
USING (public.has_role(auth.uid(), 'admin'::app_role));

-- Create trigger for updated_at
CREATE TRIGGER update_wallet_withdrawal_requests_updated_at
BEFORE UPDATE ON public.wallet_withdrawal_requests
FOR EACH ROW
EXECUTE FUNCTION public.update_updated_at_column();

-- Add index for faster queries
CREATE INDEX idx_wallet_withdrawal_requests_user_id ON public.wallet_withdrawal_requests(user_id);
CREATE INDEX idx_wallet_withdrawal_requests_status ON public.wallet_withdrawal_requests(status);