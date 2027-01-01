# GADNET Template Architecture

This document describes the template architecture for the GADNET Zero Trust Router web interface.

## Template Inheritance Patterns

### Templates Extending base.html

These templates inherit full admin functionality including:
- PWA manifest and service worker registration
- Full CSS framework (design-system.css, framework.css, main.css)
- Admin header/navigation (admin_header.html partial)
- Mock data toggle for development
- Toast notifications

**Templates:**
| Template | Purpose |
|----------|---------|
| `setup_page.html` | Initial device setup - Step 1 (QR code generation) |
| `service_restarting.html` | Service restart transition page (mTLS enablement) |
| `admin_dashboard.html` | Main admin panel after setup |
| `credentials.html` | WebAuthn credential management |
| `active_sessions.html` | Active session monitoring |
| `session_policy_manager.html` | Session policy configuration |
| `zone_manager.html` | Network zone management |
| `network_map.html` | Interactive network topology |

### Standalone Templates

These templates are intentionally standalone (do not extend base.html) for:
- **Captive portal compatibility** - Work in restricted network environments
- **Lighter weight** - Faster loading on constrained connections
- **No PWA overhead** - Simpler pages during initial setup

**Templates:**
| Template | Purpose |
|----------|---------|
| `install_ca.html` | CA certificate installation - Step 2 |
| `setup_certificate.html` | Certificate/passkey setup - Steps 3-6 (internal substeps) |
| `verify_pin.html` | Two-factor PIN verification (post-setup authentication) |
| `mobile_certificate_setup.html` | Mobile device setup flow |
| `captive_portal.html` | WiFi authorization portal (HTTPS) |
| `http_captive_portal.html` | HTTP captive portal (pre-CA install) |

## Admin Setup Flow

The 6-step admin setup flow displayed in `setup_stepper.html`:

```
Step 1: Device     -> setup_page.html
Step 2: CA Cert    -> install_ca.html
Step 3: Auth       -> setup_certificate.html (contains internal substeps)
Step 4: Verify     -> (handled internally in setup_certificate.html)
Step 5: Net        -> (handled internally in setup_certificate.html)
Step 6: Done       -> service_restarting.html -> admin_dashboard.html
```

### setup_certificate.html Internal Substeps

The `setup_certificate.html` template handles multiple internal steps via JavaScript:
- `step-qr` - Mobile QR setup option
- `step-passkey-direct` - Direct passkey/biometric registration
- `step-keygen` - Cryptographic key generation
- `step-pin` - Certificate PIN setup (4-8 digits)
- `step-download` - Certificate ready/backup download
- `step-verify` - Verify certificate installation
- `step-transition` - Network transition to admin VLAN
- `step-finalizing` - Server restart with mTLS enabled

## HTTP Captive Portal Flow

A separate 3-step flow for initial HTTP setup (before CA certificate is trusted):

```
Step 1: Cert       -> Download CA certificate
Step 2: PIN        -> Enter router console PIN
Step 3: Continue   -> Redirect to HTTPS setup
```

## Shared Partials

Located in `partials/` directory:

| Partial | Purpose |
|---------|---------|
| `portal_header.html` | Unified header with logo and theme toggle |
| `portal_footer.html` | Footer with copyright |
| `setup_stepper.html` | 6-step progress indicator |
| `security_meta.html` | Security meta tags (XSS, MIME, Referrer) |
| `theme_toggle.html` | Dark/light mode toggle button |
| `pin_input.html` | Reusable 4-8 digit PIN input boxes |
| `platform_tabs.html` | OS platform tab navigation |
| `platform_instructions.html` | OS-specific CA installation instructions |
| `ca_download_section.html` | CA certificate download buttons |
| `admin_header.html` | Admin navigation sidebar |

## Security Considerations

1. **XSS Protection**: All templates use `| e` filter for user/config values
2. **CSRF Protection**: Forms include `csrf_token` hidden field
3. **CSP Nonce**: Scripts include `nonce="{{ csp_nonce }}"` when available
4. **Security Headers**: Included via `security_meta.html` partial

## Adding New Templates

1. **For admin pages**: Extend `base.html` and include `admin_header.html`
2. **For portal pages**: Use standalone structure with `security_meta.html`
3. **Always use partials** for common components (theme toggle, PIN input, etc.)
4. **Follow naming conventions**:
   - `*_page.html` - Full page templates
   - `*_portal.html` - Portal/guest-facing pages
   - `*_manager.html` - Admin management pages
