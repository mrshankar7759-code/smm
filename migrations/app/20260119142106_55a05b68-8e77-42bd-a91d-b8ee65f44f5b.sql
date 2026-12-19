-- Enable realtime for support_replies table
ALTER PUBLICATION supabase_realtime ADD TABLE public.support_replies;

-- Enable realtime for support_tickets table (for status updates)
ALTER PUBLICATION supabase_realtime ADD TABLE public.support_tickets;