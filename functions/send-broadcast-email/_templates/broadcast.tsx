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
} from 'npm:@react-email/components@0.0.22'
import * as React from 'npm:react@18.3.1'

interface MediaItem {
  url: string
  type: 'image' | 'video'
  name: string
}

interface QuickLink {
  text: string
  url: string
}

interface BroadcastEmailProps {
  heading: string
  content: string
  emailType: 'announcement' | 'maintenance' | 'service_launch' | 'general'
  ctaText?: string
  ctaUrl?: string
  media?: MediaItem[]
  quickLinks?: QuickLink[]
}

const EMAIL_TYPE_CONFIG = {
  announcement: {
    icon: '🚀',
    previewPrefix: 'New Feature:',
    noteText: 'We\'re excited to share this with you!',
  },
  maintenance: {
    icon: '🔧',
    previewPrefix: 'Maintenance Notice:',
    noteText: 'We apologize for any inconvenience.',
  },
  service_launch: {
    icon: '⭐',
    previewPrefix: 'New Service:',
    noteText: 'Check out what\'s new!',
  },
  general: {
    icon: '📢',
    previewPrefix: 'Update:',
    noteText: 'Thank you for being with us!',
  },
}

export const BroadcastEmail = ({
  heading,
  content,
  emailType,
  ctaText,
  ctaUrl,
  media,
  quickLinks,
}: BroadcastEmailProps) => {
  const config = EMAIL_TYPE_CONFIG[emailType] || EMAIL_TYPE_CONFIG.general

  // Process content to handle line breaks
  const contentParagraphs = content.split('\n').filter(p => p.trim())

  return (
    <Html>
      <Head>
        <style>
          {`
            @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
          `}
        </style>
      </Head>
      <Preview>{config.previewPrefix} {heading}</Preview>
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
            {/* Type Icon */}
            <Section style={iconContainer}>
              <Text style={typeIcon}>{config.icon}</Text>
            </Section>

            <Heading style={headingStyle}>{heading}</Heading>
            
            {/* Content Paragraphs */}
            {contentParagraphs.map((paragraph, index) => (
              <Text key={index} style={paragraphStyle}>
                {paragraph}
              </Text>
            ))}

            {/* Media Section */}
            {media && media.length > 0 && (
              <Section style={mediaSection}>
                {media.map((item, index) => (
                  <Section key={index} style={mediaItem}>
                    {item.type === 'image' ? (
                      <Img
                        src={item.url}
                        alt={item.name}
                        style={mediaImage}
                      />
                    ) : (
                      <Section style={videoPlaceholder}>
                        <Text style={videoIcon}>🎬</Text>
                        <Link href={item.url} style={videoLink}>
                          ▶ Watch Video: {item.name}
                        </Link>
                      </Section>
                    )}
                  </Section>
                ))}
              </Section>
            )}

            {/* CTA Button */}
            {ctaText && ctaUrl && (
              <Section style={buttonContainer}>
                <Link href={ctaUrl} style={button}>
                  {ctaText}
                </Link>
              </Section>
            )}

            {/* Note Section */}
            <Section style={noteSection}>
              <Text style={noteIcon}>💫</Text>
              <Text style={noteText}>{config.noteText}</Text>
            </Section>
          </Section>

          {/* Footer */}
          <Section style={footer}>
            <Hr style={footerDivider} />

            {/* Quick Links Row - Dynamic from Admin */}
            {quickLinks && quickLinks.length > 0 && (
              <Section style={quickLinksContainer}>
                {quickLinks.map((link, index) => (
                  <Link key={index} href={link.url} style={quickLinkButton}>
                    {link.text}
                  </Link>
                ))}
              </Section>
            )}
            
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
              You're receiving this because you're a KoreanSMM member.
            </Text>
          </Section>
        </Container>
      </Body>
    </Html>
  )
}

export default BroadcastEmail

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

const typeIcon = {
  fontSize: '48px',
  margin: '0',
}

const headingStyle = {
  fontSize: '28px',
  fontWeight: '700',
  color: '#1a1a2e',
  textAlign: 'center' as const,
  margin: '0 0 24px 0',
  letterSpacing: '-0.5px',
}

const paragraphStyle = {
  fontSize: '16px',
  lineHeight: '26px',
  color: '#4a5568',
  margin: '0 0 16px 0',
}

const mediaSection = {
  marginTop: '24px',
  marginBottom: '24px',
}

const mediaItem = {
  marginBottom: '16px',
}

const mediaImage = {
  width: '100%',
  maxWidth: '520px',
  height: 'auto',
  borderRadius: '12px',
  border: '1px solid #e2e8f0',
}

const videoPlaceholder = {
  backgroundColor: '#f8fafc',
  borderRadius: '12px',
  padding: '24px',
  textAlign: 'center' as const,
  border: '1px solid #e2e8f0',
}

const videoIcon = {
  fontSize: '32px',
  margin: '0 0 12px 0',
}

const videoLink = {
  color: '#6366f1',
  fontSize: '14px',
  fontWeight: '600',
  textDecoration: 'none',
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

const noteSection = {
  backgroundColor: '#f8fafc',
  borderRadius: '12px',
  padding: '16px 20px',
  marginTop: '32px',
  border: '1px solid #e2e8f0',
}

const noteIcon = {
  fontSize: '20px',
  margin: '0 0 8px 0',
  textAlign: 'center' as const,
}

const noteText = {
  fontSize: '14px',
  lineHeight: '22px',
  color: '#64748b',
  margin: '0',
  textAlign: 'center' as const,
}

const footer = {
  padding: '32px 0 0 0',
}

const footerDivider = {
  borderTop: '1px solid #e2e8f0',
  margin: '0 0 24px 0',
}

const quickLinksContainer = {
  textAlign: 'center' as const,
  marginBottom: '20px',
}

const quickLinkButton = {
  display: 'inline-block',
  backgroundColor: '#f1f5f9',
  color: '#475569',
  fontSize: '12px',
  fontWeight: '500',
  padding: '8px 14px',
  borderRadius: '6px',
  textDecoration: 'none',
  margin: '0 4px 8px 4px',
  border: '1px solid #e2e8f0',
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
