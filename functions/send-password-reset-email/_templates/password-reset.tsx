import {
  Body,
  Container,
  Head,
  Heading,
  Html,
  Img,
  Link,
  Preview,
  Section,
  Text,
  Hr,
  Button,
  Row,
  Column,
} from 'npm:@react-email/components@0.0.22'
import * as React from 'npm:react@18.3.1'

interface PasswordResetEmailProps {
  resetUrl: string
  userName?: string
}

export const PasswordResetEmail = ({
  resetUrl,
  userName,
}: PasswordResetEmailProps) => (
  <Html>
    <Head>
      <style>
        {`
          @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
        `}
      </style>
    </Head>
    <Preview>Reset your KoreanSMM password</Preview>
    <Body style={main}>
      <Container style={container}>
        {/* Header with Logo */}
        <Section style={headerSection}>
          <Img
            src="https://ktqocmffxzgkpdgckbfc.supabase.co/storage/v1/object/public/email-assets/logo.png?v=1"
            alt="KoreanSMM"
            width="60"
            height="60"
            style={logo}
          />
          <Text style={brandName}>KoreanSMM</Text>
        </Section>

        {/* Gradient Divider */}
        <Section style={gradientDivider} />

        {/* Main Card */}
        <Section style={card}>
          {/* Lock Icon */}
          <Section style={iconContainer}>
            <Text style={lockIcon}>🔐</Text>
          </Section>

          <Heading style={heading}>Reset Your Password</Heading>
          
          <Text style={paragraph}>
            Hi{userName ? ` ${userName}` : ' there'},
          </Text>
          
          <Text style={paragraph}>
            We received a request to reset your KoreanSMM account password. 
            Click the button below to set a new one.
          </Text>

          {/* CTA Button */}
          <Section style={buttonContainer}>
            <Link href={resetUrl} style={button}>
              Reset Password
            </Link>
          </Section>

          {/* Security Note */}
          <Section style={securityNote}>
            <Text style={securityIcon}>🔒</Text>
            <Text style={securityText}>
              If you didn't request this, you can safely ignore this email. 
              Your password will remain unchanged.
            </Text>
          </Section>

          {/* Expiry Note */}
          <Text style={expiryText}>
            This link will expire in 1 hour for your security.
          </Text>
        </Section>

        {/* Footer */}
        <Section style={footer}>
          <Hr style={footerDivider} />
          
          <Text style={footerTagline}>
            Grow your digital presence ✨
          </Text>

          {/* Social Links */}
          <Section style={socialContainer}>
            <Link href="https://instagram.com/koreansmm" style={socialLink}>
              Instagram
            </Link>
            <Text style={socialDot}>•</Text>
            <Link href="https://twitter.com/koreansmm" style={socialLink}>
              Twitter
            </Link>
            <Text style={socialDot}>•</Text>
            <Link href="https://koreansmm.com" style={socialLink}>
              Website
            </Link>
          </Section>

          <Text style={footerCopyright}>
            © 2026 KoreanSMM. All rights reserved.
          </Text>

          <Text style={footerAddress}>
            You're receiving this email because you requested a password reset.
          </Text>
        </Section>
      </Container>
    </Body>
  </Html>
)

export default PasswordResetEmail

// Styles
const main = {
  backgroundColor: '#f4f4f7',
  fontFamily: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif",
  padding: '40px 20px',
}

const container = {
  maxWidth: '600px',
  margin: '0 auto',
}

const headerSection = {
  textAlign: 'center' as const,
  padding: '20px 0',
}

const logo = {
  margin: '0 auto',
  borderRadius: '16px',
}

const brandName = {
  fontSize: '24px',
  fontWeight: '700',
  background: 'linear-gradient(135deg, #6366f1 0%, #8b5cf6 50%, #06b6d4 100%)',
  WebkitBackgroundClip: 'text',
  WebkitTextFillColor: 'transparent',
  backgroundClip: 'text',
  margin: '12px 0 0 0',
  letterSpacing: '-0.5px',
}

const gradientDivider = {
  height: '4px',
  background: 'linear-gradient(90deg, #6366f1 0%, #8b5cf6 50%, #06b6d4 100%)',
  borderRadius: '2px',
  margin: '0 0 32px 0',
}

const card = {
  backgroundColor: '#ffffff',
  borderRadius: '20px',
  padding: '48px 40px',
  boxShadow: '0 4px 24px rgba(99, 102, 241, 0.08), 0 1px 3px rgba(0, 0, 0, 0.04)',
  border: '1px solid rgba(99, 102, 241, 0.08)',
}

const iconContainer = {
  textAlign: 'center' as const,
  marginBottom: '24px',
}

const lockIcon = {
  fontSize: '48px',
  margin: '0',
}

const heading = {
  fontSize: '28px',
  fontWeight: '700',
  color: '#1a1a2e',
  textAlign: 'center' as const,
  margin: '0 0 24px 0',
  letterSpacing: '-0.5px',
}

const paragraph = {
  fontSize: '16px',
  lineHeight: '26px',
  color: '#4a5568',
  margin: '0 0 16px 0',
}

const buttonContainer = {
  textAlign: 'center' as const,
  margin: '32px 0',
}

const button = {
  display: 'inline-block',
  background: 'linear-gradient(135deg, #6366f1 0%, #8b5cf6 50%, #06b6d4 100%)',
  color: '#ffffff',
  fontSize: '16px',
  fontWeight: '600',
  padding: '16px 48px',
  borderRadius: '12px',
  textDecoration: 'none',
  boxShadow: '0 4px 16px rgba(99, 102, 241, 0.35)',
  letterSpacing: '0.3px',
}

const securityNote = {
  backgroundColor: '#f8fafc',
  borderRadius: '12px',
  padding: '16px 20px',
  marginTop: '32px',
  border: '1px solid #e2e8f0',
}

const securityIcon = {
  fontSize: '20px',
  margin: '0 0 8px 0',
  textAlign: 'center' as const,
}

const securityText = {
  fontSize: '14px',
  lineHeight: '22px',
  color: '#64748b',
  margin: '0',
  textAlign: 'center' as const,
}

const expiryText = {
  fontSize: '13px',
  color: '#94a3b8',
  textAlign: 'center' as const,
  margin: '24px 0 0 0',
}

const footer = {
  padding: '32px 0 0 0',
}

const footerDivider = {
  borderTop: '1px solid #e2e8f0',
  margin: '0 0 24px 0',
}

const footerTagline = {
  fontSize: '15px',
  color: '#6366f1',
  textAlign: 'center' as const,
  fontWeight: '500',
  margin: '0 0 16px 0',
}

const socialContainer = {
  textAlign: 'center' as const,
  marginBottom: '16px',
}

const socialLink = {
  color: '#94a3b8',
  fontSize: '13px',
  textDecoration: 'none',
}

const socialDot = {
  color: '#cbd5e1',
  fontSize: '13px',
  margin: '0 8px',
  display: 'inline',
}

const footerCopyright = {
  fontSize: '13px',
  color: '#94a3b8',
  textAlign: 'center' as const,
  margin: '0 0 8px 0',
}

const footerAddress = {
  fontSize: '12px',
  color: '#cbd5e1',
  textAlign: 'center' as const,
  margin: '0',
}
