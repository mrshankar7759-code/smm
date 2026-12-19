-- Fix the transactions status check constraint to include 'processing'
ALTER TABLE public.transactions DROP CONSTRAINT transactions_status_check;

ALTER TABLE public.transactions ADD CONSTRAINT transactions_status_check 
CHECK (status = ANY (ARRAY['pending'::text, 'processing'::text, 'completed'::text, 'failed'::text]));