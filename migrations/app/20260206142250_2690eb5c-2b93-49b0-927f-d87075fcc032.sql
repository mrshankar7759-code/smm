-- Create email templates table
CREATE TABLE public.email_templates (
  id UUID NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  icon VARCHAR(50) DEFAULT '📧',
  email_type VARCHAR(50) NOT NULL DEFAULT 'general',
  subject VARCHAR(255) NOT NULL,
  heading VARCHAR(255) NOT NULL,
  content TEXT NOT NULL,
  cta_text VARCHAR(100),
  cta_url VARCHAR(500),
  is_active BOOLEAN DEFAULT true,
  sort_order INTEGER DEFAULT 0,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

-- Enable RLS
ALTER TABLE public.email_templates ENABLE ROW LEVEL SECURITY;

-- Create policy for admin access only
CREATE POLICY "Admin full access to email templates" 
ON public.email_templates 
FOR ALL 
USING (public.has_role(auth.uid(), 'admin'));

-- Create trigger for updated_at
CREATE TRIGGER update_email_templates_updated_at
BEFORE UPDATE ON public.email_templates
FOR EACH ROW
EXECUTE FUNCTION public.update_updated_at_column();

-- Insert default templates
INSERT INTO public.email_templates (name, icon, email_type, subject, heading, content, cta_text, cta_url, sort_order)
VALUES 
  ('New Feature', '🚀', 'announcement', 
   'Exciting New Feature Launch! 🚀', 
   'Introducing Quick Drip Feed!',
   'We are thrilled to announce our latest feature that will transform your social media growth strategy!

🎯 What''s New?
Quick Drip Feed allows you to automatically spread your order delivery over time, making your growth look 100% organic and natural.

⚡ Key Benefits:
• Gradual delivery prevents account flags
• Customizable speed templates  
• Works with all services
• Set it and forget it!

This feature is now live and ready for you to use. Log in to your dashboard to try it out!',
   'Try It Now', 
   'https://digitalxfame.lovable.app/order',
   1),
  
  ('Maintenance', '🔧', 'maintenance',
   '⚠️ Scheduled Maintenance Notice',
   'Scheduled System Maintenance',
   'We wanted to give you advance notice about upcoming maintenance to ensure uninterrupted service.

📅 Maintenance Schedule:
• Date: [INSERT DATE]
• Time: [INSERT TIME] 
• Duration: Approximately 2-4 hours

🔧 What''s Happening:
We''re upgrading our infrastructure to provide you with even faster and more reliable service.

✅ What You Need to Do:
• Complete any pending orders before maintenance
• Orders placed during maintenance will be queued
• All services will resume automatically after completion

We appreciate your patience and understanding!',
   NULL, NULL, 2),
  
  ('New Service', '⭐', 'service_launch',
   '⭐ New Premium Service Available!',
   'Introducing Our Latest Service!',
   'Great news! We''ve added a highly requested service to our platform.

🆕 New Service Details:
• Service: [SERVICE NAME]
• Platform: [PLATFORM]
• Starting Price: [PRICE]
• Delivery Speed: [SPEED]

💎 Why You''ll Love It:
• Premium quality engagement
• Fast delivery times
• 24/7 customer support
• Money-back guarantee

Don''t miss out on this amazing addition to boost your social media presence!',
   'Order Now',
   'https://digitalxfame.lovable.app/order',
   3),
  
  ('General Update', '📢', 'general',
   '📢 Important Update from DigitalXFame',
   'Platform Updates & Improvements',
   'We''ve been working hard to improve your experience on our platform. Here''s what''s new:

✨ Recent Improvements:
• Faster order processing times
• Enhanced dashboard analytics
• New payment methods added
• Improved customer support

🎁 Coming Soon:
• More service options
• Mobile app improvements
• Referral program enhancements

Thank you for being a valued member of our community. We''re committed to providing you with the best social media growth services!

Questions? Our support team is available 24/7 to help you.',
   'Visit Dashboard',
   'https://digitalxfame.lovable.app/dashboard',
   4),

  ('Special Offer', '🎁', 'announcement',
   '🎁 Exclusive Offer Just For You!',
   'Limited Time Special Offer!',
   'As a valued member, we''re offering you an exclusive deal!

🔥 Special Offer Details:
• Bonus: 20% Extra on All Deposits
• Code: SPECIAL20
• Valid: [INSERT DATES]

💰 How to Claim:
1. Log into your account
2. Go to Wallet section
3. Make a deposit
4. Apply code: SPECIAL20
5. Enjoy 20% extra credit!

⏰ Hurry! This offer expires soon and won''t be repeated.

Don''t miss this opportunity to supercharge your social media growth!',
   'Claim Offer',
   'https://digitalxfame.lovable.app/wallet',
   5),

  ('Security Alert', '🔐', 'general',
   '🔐 Important Security Update',
   'Keep Your Account Secure',
   'Your account security is our top priority. Here''s an important update:

🛡️ Security Enhancements:
• Enhanced login protection
• Improved password security
• Activity monitoring enabled

📋 Recommended Actions:
• Update your password regularly
• Enable 2FA if available
• Review recent account activity
• Report any suspicious activity

🚨 Important Reminders:
• We will NEVER ask for your password via email
• Always log in through official website only
• Contact support if you notice anything unusual

Stay safe and secure with DigitalXFame!',
   'Check Account',
   'https://digitalxfame.lovable.app/settings',
   6);