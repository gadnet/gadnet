'use strict';

class I18n {
    #locale = 'en';
    #translations = {};
    #fallbackLocale = 'en';
    #loadedLocales = new Set();

    #defaultTranslations = Object.freeze({
        'admin.wifi.newNetworkBtn': 'Set up a new Wi-Fi network',
        'dashboard.zone.admin': 'Administration',
        'dashboard.zone.quarantine': 'Quarantine',
        'dashboard.zone.isolation': 'Isolated devices',
        'dashboard.zone.infrastructure': 'Network equipment',
        'dashboard.zone.dmz': 'Separate network (DMZ)',
        'dashboard.zone.iot': 'Smart devices',
        'dashboard.zone.guest': 'Guests',
        'dashboard.zone.trusted': 'Trusted devices',
        'dashboard.isolationPill': 'In isolation: {count}',
        'dashboard.devicesOffline': '{count} not connected',
        'dashboard.devicesConnected': '{count} connected',
        'dashboard.zoneDevices': '{name}: {count} devices',
        'nextAction.deferred': 'The remaining reminders were postponed. The network status still shows these unresolved issues.',
        'overview.checksOptional': '{passing} checks passed; {skipped} optional checks do not apply.',
        'dashboard.details.hide': 'Hide technical details',
        'dashboard.details.show': 'Show technical details',
        'overview.blocksUnavailable': 'Block statistics could not be checked.',
        'overview.hardwareUnknown': 'Router load or temperature measurements are incomplete.',
        'overview.hardwareOk': 'Router load and temperature are normal.',
        'overview.nothingBlocked': 'No blocked events were recorded in the last 24 hours.',
        'overview.blockedSites': 'In the last 24 hours your rules stopped {sites} DNS queries.',
        'overview.blockedConnections': 'In the last 24 hours your rules stopped {connections} connection attempts.',
        'overview.blockedBoth': 'In the last 24 hours your rules stopped {connections} connection attempts and {sites} DNS queries. These are events, not a count of attacks or unique websites.',
        'verdict.internet.degraded': 'Connection problem',
        'attention.wan_down': 'Internet tests failed: DNS and secure connections are not responding.',
        'attention.monitoring_unverified': 'Some network checks could not be completed. Check monitoring before relying on the protection status.',
        'attention.internet_degraded': 'Internet tests found a problem with DNS or secure connections. Check the connection.',
        'auth.signIn': `Sign In to ${typeof window !== 'undefined' ? window.location.hostname : 'Gadnet'}`,
        'auth.signInWithPasskey': 'Sign in with Passkey',
        'auth.biometricOnly': 'Secure biometric authentication only',
        'auth.emergencyCertAccess': 'Emergency Certificate Access',
        'auth.adminRecovery': 'Admin Account Recovery',
        'auth.backToSignIn': 'Back to sign-in options',
        'auth.authenticateWithCert': 'Authenticate with Certificate',
        'auth.recoverAccess': 'Recover Access',
        'auth.processing': 'Processing account recovery...',
        'auth.invalidCredentials': 'Invalid credentials',
        'auth.sessionExpired': 'Session Expired',
        'auth.sessionEndedMessage': 'Your session has ended. Please sign in again to continue.',
        'auth.signInAgain': 'Sign In Again',
        'auth.adminUsername': 'Administrator Username',
        'auth.clientCertificate': 'Client Certificate (PEM)',
        'auth.recoveryPhrase': 'Recovery Phrase (12 words)',
        'auth.enterRecoveryPhrase': 'Enter the 12-word recovery phrase in the correct order',
        'auth.pasteAllWords': 'or paste all words at once',
        'auth.useNumberedFields': 'use numbered fields',
        'auth.showWords': 'Show words',
        'auth.hideWords': 'Hide words',
        'auth.wordN': 'Word {n}',
        'auth.accountRecoveredSuccess': 'Account recovered successfully! Configure a new device for sign-in.',

        'toast.success': 'Success',
        'toast.error': 'Error',
        'toast.warning': 'Warning',
        'toast.info': 'Info',
        'toast.loading': 'Loading...',
        'toast.operationCompleted': 'Operation completed successfully',
        'toast.operationFailed': 'Operation failed',

        'router.navigationFailed': 'Navigation failed, reloading…',

        'validation.required': '{field} is required',
        'validation.invalidMac': 'Invalid MAC address format',
        'validation.invalidIp': 'Invalid IP address format',
        'validation.invalidHostname': 'Invalid hostname format',
        'validation.invalidPort': 'Invalid port number (1-65535)',
        'validation.invalidCredentialName': 'Invalid credential name (1-64 alphanumeric characters)',
        'validation.minLength': '{field} must be at least {min} characters',
        'validation.maxLength': '{field} must be no more than {max} characters',
        'validation.invalidFormat': 'Invalid {field} format',

        'action.save': 'Save',
        'action.cancel': 'Cancel',
        'action.delete': 'Delete',
        'action.edit': 'Edit',
        'action.add': 'Add',
        'action.remove': 'Remove',
        'action.confirm': 'Confirm',
        'action.close': 'Close',
        'action.refresh': 'Refresh',
        'action.loading': 'Loading...',

        'status.online': 'Online',
        'status.offline': 'Offline',
        'status.connected': 'Connected',
        'status.disconnected': 'Disconnected',
        'status.pending': 'Pending',
        'status.active': 'Active',
        'status.inactive': 'Inactive',

        'error.unknown': 'An unknown error occurred',
        'error.network': 'Network error. Please check your connection.',
        'error.timeout': 'Request timed out. Please try again.',
        'error.unauthorized': 'Unauthorized. Please sign in again.',
        'error.forbidden': 'Access denied.',
        'error.notFound': 'Resource not found.',
        'error.serverError': 'Server error. Please try again later.',

        'a11y.closeNotification': 'Close notification',
        'a11y.closeDialog': 'Close dialog',
        'a11y.closeMenu': 'Close menu',
        'a11y.openMenu': 'Open menu',
        'a11y.loading': 'Loading, please wait...',
        'a11y.required': 'Required field',

        'admin.recovery.title': 'ADMINISTRATOR RECOVERY PHRASE',
        'admin.recovery.saveWarning': 'SAVE THESE WORDS IN A SECURE LOCATION!',
        'admin.recovery.oneTimeUse': 'This phrase can be used only ONCE to recover access.',
        'admin.recovery.yourPhrase': 'Your recovery phrase:',
        'admin.recovery.instructions': 'Recovery instructions:',
        'admin.recovery.afterUse': 'After using the phrase, a new one will be generated. Save it again!',
        'admin.recovery.printBtn': 'Print',
        'admin.recovery.copyBtn': 'Copy words',
        'admin.recovery.savedBtn': 'I saved the phrase securely',
        'admin.recovery.copied': 'Copied!',
        'admin.recovery.copyFailed': 'Failed to copy to clipboard. Please copy the words manually.',
        'admin.recovery.popupBlocked': 'Pop-up blocked. Please allow pop-ups for this site and try again.',

        'admin.settings.addDeviceTag': 'Add Device Tag',
        'admin.settings.tagValue': 'Tag Value',
        'admin.settings.displayLabel': 'Display Label',
        'admin.settings.color': 'Color',

        'admin.wifi.configuration': 'WiFi Configuration',

        'common.copiedToClipboard': 'Copied to clipboard',
        'common.copyFailed': 'Failed to copy to clipboard',
        'action.retry': 'Retry',
        'common.apply': 'Apply',
        'common.cancel': 'Cancel',
        'common.edit': 'Edit',
        'common.save': 'Save',
        'common.delete': 'Delete',
        'common.add': 'Add',
        'common.yes': 'Yes',
        'common.no': 'No',

        'dashboard.env.unknownHw': 'Unknown hardware',
        'dashboard.env.naTemp': 'n/a',
        'dashboard.security.level.normal': 'Normal',
        'dashboard.security.level.low': 'Low',
        'dashboard.security.level.medium': 'Medium',
        'dashboard.security.level.high': 'High',
        'dashboard.security.level.critical': 'Critical',
        'dashboard.security.level.unknown': 'Unknown',
        'dashboard.security.ml.unknown': 'ML: —',
        'dashboard.security.ml.warmup': 'ML: warming up',
        'dashboard.security.ml.stale': 'ML: stale',
        'dashboard.security.ml.active': 'ML: active',
        'dashboard.crypto.verdict.active': 'Active',
        'dashboard.crypto.verdict.degraded': 'Degraded',
        'dashboard.crypto.verdict.inactive': 'Inactive',
        'dashboard.crypto.verdict.pristine': 'Ready — no sessions yet',
        'dashboard.crypto.verdict.awaiting_clients': 'Ready — awaiting clients',
        'dashboard.crypto.verdict.unknown': 'Unknown',
        'dashboard.crypto.verdict.pending': 'Checking…',
        'dashboard.crypto.verdict.checking': 'Checking…',
        'dashboard.crypto.expired': 'expired',
        'dashboard.crypto.daysShort': 'd',
        'dashboard.dns.blocked': 'blocked',
        'dashboard.dns.noBlocks': 'No blocked domains',
        'dashboard.ai.mode.blockAll': 'All blocked',
        'dashboard.ai.mode.allowAll': 'All allowed',
        'dashboard.ai.mode.allowSelected': 'Selected only',
        'dashboard.ai.mode.unrestricted': 'Unrestricted',
        'dashboard.ai.rulesOne': '1 rule',
        'dashboard.ai.rulesMany': '{count} rules',
        'dashboard.ai.noUse': 'No AI service used today',

        'dashboard.activity.empty': 'No recent activity',
        'dashboard.activity.error': 'Failed to load activity',
        'dashboard.activity.unknown': 'Unknown event',
        'dashboard.activity.repeatTitle': '{count} occurrences',
        'dashboard.activity.event.session_created': 'Signed in',
        'dashboard.activity.event.session_terminated': 'Session ended',
        'dashboard.activity.event.authentication_attempt': 'Sign-in attempt',
        'dashboard.activity.event.authorization_failure': 'Access denied',
        'dashboard.activity.event.device_authorized': 'Device authorised',
        'dashboard.activity.event.device_blocked': 'Device blocked',
        'dashboard.activity.event.device_unblocked': 'Device unblocked',
        'dashboard.activity.event.device_isolated': 'Device isolated',
        'dashboard.activity.event.device_zone_assigned': 'Device moved to zone',
        'dashboard.activity.event.zone_creation_completed': 'Zone created',
        'dashboard.activity.event.firewall_rule_added': 'Firewall rule added',
        'dashboard.activity.event.firewall_rule_removed': 'Firewall rule removed',
        'dashboard.activity.event.firewall_reloaded': 'Firewall reloaded',
        'dashboard.activity.event.certificate_revoked': 'Certificate revoked',
        'dashboard.activity.event.local_cert_issued': 'Certificate issued',
        'dashboard.activity.event.wifi_config_changed': 'Wi-Fi settings changed',
        'dashboard.activity.event.security_threat_detected': 'Threat detected',
        'dashboard.activity.event.security_alert': 'Security alert',
        'dashboard.activity.event.passkey_registered': 'Passkey registered',
        'dashboard.activity.event.user_created': 'User created',
        'dashboard.activity.event.system_config_update': 'Settings updated',
        'dashboard.activity.event.update_applied': 'Update applied',
        'dashboard.bento.sizeTitle': 'Card width',
        'dashboard.bento.resized': 'Card width: {cols}',
        'dashboard.bento.moved': 'Card moved',
        'dashboard.bento.resetLayout': 'Reset layout',
        'dashboard.bento.resetConfirm': 'Reset all cards to their default size, order and position?',

        'dashboard.density.comfortable': 'Comfortable',
        'dashboard.density.compact': 'Compact',
        'dashboard.density.dense': 'Dense',
        'dashboard.density.current': 'Interface density: {density}',

        'dashboard.config.exported': 'Dashboard configuration downloaded',
        'dashboard.config.exportFailed': 'Could not export the configuration',
        'dashboard.config.imported': 'Configuration loaded - reloading',
        'dashboard.config.err.tooLarge': 'That file is too large',
        'dashboard.config.err.badJson': 'That file is not valid JSON',
        'dashboard.config.err.badVersion': 'Unsupported configuration version',
        'dashboard.config.err.readFailed': 'Could not read that file',
        'dashboard.config.err.generic': 'That file is not a valid dashboard configuration',

        'dashboard.security.drift': 'Drift',
        'dashboard.security.modelAge': 'model age',
        'dashboard.security.sev.low': 'Low',
        'dashboard.security.sev.medium': 'Medium',
        'dashboard.security.sev.high': 'High',
        'dashboard.security.sev.critical': 'Critical',
        'dashboard.crypto.verdict.failed': 'Source not responding',
        'dashboard.status.pending': 'Checking…',
        'dashboard.status.failed': 'Source not responding',
        'dashboard.status.stale': 'Out of date',
        'dashboard.traffic.noData': 'No traffic recorded yet',
        'dashboard.delta.vsPrevHour': 'latest quarter of the chart vs the quarter before',
        'dashboard.live.live': 'Live',
        'dashboard.live.polling': 'Auto-refresh',
        'dashboard.live.stalled': 'Stalled',
        'dashboard.session.expired': 'Your session has expired. Data below may be out of date.',
        'dashboard.session.signInAgain': 'Sign in again',
        'common.dismiss': 'Dismiss',

        'pin.verified': 'PIN verified! Redirecting...',
        'pin.securityTokenMissing': 'Security token missing. Please reload the page.',

        'networkMap.announce.mapLoaded': 'Network map loaded successfully',
        'networkMap.announce.authFailed': 'Authentication failed. Please log in and try again.',
        'networkMap.announce.loadFailed': 'Failed to load network map. Please refresh the page.',
        'networkMap.announce.menuOpened': 'Map menu opened',
        'networkMap.announce.menuClosed': 'Map menu closed',
        'networkMap.error.moduleLoadFailed': 'Could not load {module}. Check your connection and try again.',
        'networkMap.announce.refreshing': 'Refreshing network data',
        'networkMap.announce.exportedBoth': 'Map exported as PNG and SVG',
        'networkMap.announce.exportedPng': 'Map exported as PNG (SVG unavailable)',
        'networkMap.announce.exportedSvg': 'Map exported as SVG (PNG unavailable)',
        'networkMap.announce.exportFailed': 'Failed to export map',
        'networkMap.announce.fittedToContent': 'Map fitted to content',
        'networkMap.announce.autoArranged': 'Devices auto-arranged',
        'networkMap.announce.deviceSelected': 'Selected device: {name}',
        'networkMap.announce.deviceActivated': 'Activated device: {name}',
        'networkMap.announce.deviceUpdated': 'Device {name} updated successfully',
        'networkMap.announce.deviceDeleted': 'Device deleted successfully',
        'networkMap.announce.deviceDeselected': 'Device deselected',
        'networkMap.announce.deviceRemoved': '{name} removed',
        'networkMap.announce.removeFailed': 'Failed to remove device',
        'networkMap.announce.positionsSaveFailed': 'Failed to save layout. Positions may not persist after refresh.',
        'networkMap.announce.ruleCreated': 'Connection rule created successfully',
        'networkMap.announce.filtersCleared': 'All filters cleared',
        'networkMap.announce.filtersInMenu': 'Filters available in map menu',
        'networkMap.announce.settingsSaved': 'Settings saved successfully',
        'networkMap.announce.settingsFailed': 'Failed to save settings',
        'networkMap.announce.settingsReset': 'Settings reset to defaults',
        'networkMap.announce.terminalOpened': 'Firewall terminal opened',
        'networkMap.announce.pingUnavailable': 'Ping is not available for {name}',
        'networkMap.announce.logsUnavailable': 'Device logs are not available for {name}',
        'networkMap.announce.switchedToTable': 'Switched to table view for better accessibility',
        'networkMap.announce.switchedToMap': 'Switched to map view',
        'networkMap.announce.connectionModeUpdated': 'Connection mode updated',
        'networkMap.announce.offline': 'Network connection lost. Auto-refresh paused.',
        'networkMap.announce.onlineRestored': 'Network connection restored. Refreshing data.',
        'networkMap.deviceEditor.removeTitle': 'Remove device',
        'networkMap.deviceEditor.removeConfirm': 'Remove "{name}"? This ends its session, drops its firewall rules and moves it to the isolation zone.',
        'networkMap.deviceEditor.removeAction': 'Remove',
        'networkMap.deviceEditor.removeSuccess': 'Device removed',
        'networkMap.builder.ruleCreated': 'Connection rule created',
        'networkMap.builder.ruleNotEnforced': 'Rule saved, but the firewall is disabled so nothing enforces it yet.',
        'networkMap.builder.rulePeerUnresolved': 'Rule saved, but a device in it has no known address yet, so that direction is not in force until the device connects.',
        'networkMap.builder.typeSettingsNotApplied': 'This connection type’s extra settings are not enforced yet - the rule will be created without them.',
        'networkMap.reach.title': 'Reachability: {name}',
        'networkMap.reach.loading': 'Checking the policy…',
        'networkMap.reach.loadFailed': 'Could not load reachability for this device.',
        'networkMap.reach.announce': '{name}: can reach {outbound}, reachable from {inbound}.',
        'networkMap.reach.access.full': 'All traffic',
        'networkMap.reach.access.onlyPorts': 'Only {ports}',
        'networkMap.reach.access.exceptPorts': 'All traffic except {ports}',
        'networkMap.reach.access.limited': 'Some traffic',
        'networkMap.reach.close': 'Close reachability panel',
        'networkMap.reach.directionLabel': 'Direction',
        'networkMap.reach.stageSetup': 'Setup mode: there is no admin yet, so the router does not separate devices.',
        'networkMap.reach.subtitle': 'Zone: {zone} · other devices checked: {considered}',
        'networkMap.reach.internetYes': 'Internet: allowed',
        'networkMap.reach.internetNo': 'Internet: blocked',
        'networkMap.reach.tabOutbound': 'Can reach ({count})',
        'networkMap.reach.tabInbound': 'Reachable from ({count})',
        'networkMap.reach.emptyOutbound': 'This device cannot open a connection to any other device.',
        'networkMap.reach.emptyInbound': 'No other device can open a connection to this one.',
        'networkMap.reach.zoneUnknown': 'no zone',
        'networkMap.reach.reason.setupMode': 'Setup mode - devices are not separated yet',
        'networkMap.reach.reason.sameZone': 'Same zone ({from})',
        'networkMap.reach.reason.zoneAllows': 'Zone rules allow {from} → {to}',
        'networkMap.reach.reason.zoneDenies': 'Zone rules block {from} → {to}',
        'networkMap.reach.reason.zoneUndeclared': 'No zone rule for {from} → {to}, so it is blocked',
        'networkMap.reach.reason.isolationPeers': 'Devices in the isolation zone cannot reach each other',
        'networkMap.reach.reason.isolatedSource': 'This device is isolated',
        'networkMap.reach.reason.isolatedTarget': 'The other device is isolated',
        'networkMap.reach.reason.browserOnlySource': 'This device is set to GADNET Browser only: it reaches no other device, and the web only through the GADNET Browser',
        'networkMap.reach.reason.browserOnlyTarget': 'The other device is set to GADNET Browser only and answers no other device',
        'deviceMenu.info.access': 'Access',
        'deviceMenu.info.browserOnly': 'GADNET Browser only',
        'deviceMenu.action.reachability': 'Who it can reach',
        'networkMap.reach.reason.unzonedSource': 'The sender’s address is outside every zone',
        'networkMap.reach.reason.unzonedTarget': 'The receiver’s address is outside every zone',
        'networkMap.reach.reason.noAddress': 'No IP address known',
        'networkMap.reach.reason.ruleAllows': 'Connection rule {rule} allows {ports}',
        'networkMap.reach.reason.ruleAllowsUnscoped': 'Connection rule {rule} (drawn to {peer}) opens {ports} to every device',
        'networkMap.reach.reason.ruleBlocks': 'Connection rule {rule} blocks {ports}',
        'networkMap.reach.reason.printerPinhole': 'Printer access allows {ports}',
        'networkMap.reach.reason.cameraPinhole': 'Camera recorder access allows {ports}',
        'networkMap.reach.reason.internetAllowed': 'Zone {from} has internet access',
        'networkMap.reach.reason.internetDenied': 'Zone {from} has no internet access',
        'networkMap.reach.reason.internetPolicyAllowlist': 'An internet access rule allows only chosen destinations',
        'networkMap.reach.reason.internetPolicyBlocked': 'An internet access rule blocks the internet',
        'networkMap.reach.note.derived': 'Computed from the configured policy, not read from the live firewall.',
        'networkMap.reach.note.zonePending': 'This device still holds an address from another zone; the firewall treats it by that address until it renews its lease.',
        'networkMap.reach.note.unscopedRules': 'An older connection rule still matches only the sender and the port, so it opens that port to every device, not only the one it was drawn to. It is narrowed to that device at the next restart.',
        'networkMap.reach.note.rulePeerUnresolved': 'A connection rule of this device points at a device with no known address, so that direction is not in force until the device connects.',
        'networkMap.reach.note.partialData': 'Some policy data could not be read; the result may be incomplete.',
        'networkMap.reach.action.incomplete': "Some policy data is unavailable. Refresh the report and check network diagnostics in Settings before changing access rules.",
        'networkMap.reach.action.renew': "Reconnect the device or renew its DHCP lease, then refresh the report. A device with a static address may need manual configuration.",
        'networkMap.reach.note.firewallStructureMatches': "The live firewall forwarding chains have the expected order. This structure check does not verify individual rules, DNS, DHCP or client connectivity.",
        'networkMap.reach.note.firewallStructureMismatch': "The live firewall forwarding structure differs from the expected structure. Configured policy may differ from actual behaviour. Check the firewall before changing access.",
        'networkMap.reach.note.firewallStructureUnknown': "The live firewall forwarding structure could not be verified. This report still shows the configured policy.",
        'networkMap.reach.note.firewallStructureUnsupported': "Forwarding structure verification is unavailable for this firewall backend. This report still shows the configured policy.",
        'networkMap.reach.note.firewallRecordsPresent': "Stored connection rule identifiers, chains and actions are present in the live firewall. This does not verify rule conditions, order or client connectivity.",
        'networkMap.reach.note.firewallRecordsMismatch': "Some stored connection rules are missing, duplicated or have a different chain or action in the live firewall. Check the firewall before changing access.",
        'networkMap.reach.note.firewallRecordsUnknown': "Stored connection rules could not be compared with the live firewall. This report still shows the configured policy.",
        'networkMap.reach.note.firewallConditionsMatches': "Stored connection rule conditions match the live firewall. This does not confirm rule order, DNS, DHCP or client connectivity.",
        'networkMap.reach.note.firewallConditionsMismatch': "Some stored connection rule conditions differ from the live firewall. Check the firewall before changing device access.",
        'networkMap.reach.note.firewallConditionsUnknown': "Some connection rule conditions could not be verified. This report still shows the configured policy.",
        'networkMap.reach.note.firewallOwnerOrderMatches': "Forwarding protection stages have the expected order. This does not confirm individual rule order within each stage or client connectivity.",
        'networkMap.reach.note.firewallOwnerOrderMismatch': "Forwarding protection stages are missing or out of order. Configured access may differ from actual behaviour. Check the firewall before changing device access.",
        'networkMap.reach.note.firewallOwnerOrderUnknown': "Forwarding protection stage order could not be verified. This report still shows the configured policy.",
        'networkMap.reach.note.dhcpHostEntryPresent': "The saved DHCP file contains the device and its requested zone tag. An entry on disk does not confirm that dnsmasq has loaded it.",
        'networkMap.reach.note.dhcpHostEntryMissing': "The flat-network DHCP file has no matching device and zone entry. Check whether the zone change completed.",
        'networkMap.reach.note.dhcpHostEntryUnknown': "The saved DHCP entry could not be verified.",
        'networkMap.reach.note.dhcpLeaseMatchesZone': "The current dnsmasq lease address belongs to the requested zone. This does not confirm client connectivity.",
        'networkMap.reach.note.dhcpLeaseOutsideZone': "The current dnsmasq lease address is outside the requested zone. Reconnect the device or renew its DHCP lease, then refresh the report.",
        'networkMap.reach.note.dhcpLeaseAbsent': "No valid DHCP lease was found for this device. A device with a static IP can operate without a DHCP lease.",
        'networkMap.reach.note.dhcpLeaseUnknown': "The current DHCP lease could not be verified.",
        'networkMap.reach.note.dhcpLeaseAfterConfiguration': "A matching DHCP event was recorded after the current zone configuration completed. This confirms lease activity, not full connectivity.",
        'networkMap.reach.note.dhcpLeaseBeforeConfiguration': "The matching DHCP event predates completion of the current zone configuration. No renewal has been observed since that change.",
        'networkMap.reach.note.localDnsResponds': "The local dnsmasq DNS server answered a test query. This does not confirm upstream DNS, client DNS policy or completion of configuration loading.",
        'networkMap.reach.note.localDnsUnavailable': "The local dnsmasq DNS server did not return a valid test response. Check the DNS service status.",
        'networkMap.reach.note.localDnsUnknown': "The local dnsmasq DNS response could not be checked.",
        'networkMap.error.sessionExpired': 'Your session has expired. Redirecting to login…',
        'networkMap.error.forbidden': 'You do not have permission to view this resource.',
        'networkMap.error.serverError': 'Server error. Please try again.',
        'networkMap.error.offline': 'You are offline. Reconnect to refresh the network map.',
        'networkMap.error.generic': 'Network map error: {detail}',
        'networkMap.connectionMode.clickSourceDevice': 'Click the source device',
        'networkMap.connectionMode.clickDestinationDevice': 'Click the destination device',
        'networkMap.connectionMode.clickDestinationsCount': 'Click destination devices ({count} selected) - Click Done when finished',
        'networkMap.connectionMode.clickSourcesCount': 'Click source devices ({count} selected) - Click Done when finished',
        'networkMap.connectionMode.enterIpRange': 'Enter IP range/CIDR in the dialog',
        'networkMap.connectionMode.clickDeviceForIpRange': 'Click the device to connect to the IP range',
        'networkMap.connectionMode.startPrompt': 'Click a device to start',
        'networkMap.validation.invalidApiResponse': 'Invalid API response format',
        'networkMap.validation.invalidCidr': 'Invalid IP range or CIDR format',
        'networkMap.device.online': 'Online',
        'networkMap.device.offline': 'Offline',
        'networkMap.view.map': 'Map View',
        'networkMap.view.table': 'Table View',
        'networkMap.ipRange.title': 'Enter IP Range (CIDR)',
        'networkMap.ipRange.label': 'IP Range',
        'networkMap.ipRange.help': 'Enter an IP range in CIDR notation (e.g., 192.168.1.0/24)',
        'networkMap.ipRange.close': 'Close dialog',
        'networkMap.ipRange.invalid': 'Invalid CIDR format. Use format like 192.168.1.0/24',
        'networkMap.action.ping': 'Ping',
        'networkMap.error.positionSave': 'Failed to save device position',
        'networkMap.error.positionSaveReload': 'Failed to save device position. Please reload the page.',
        'networkMap.canvas.upstream': 'UPSTREAM',
        'networkMap.canvas.zoom': 'Zoom: {value}',
        'networkMap.canvas.devices': 'Devices: {count}',
        'networkMap.status.connected': 'Connected',
        'networkMap.status.offline': 'Offline',
        'networkMap.deviceCount.all': '{count, plural, one {# device} other {# devices}}',
        'networkMap.deviceCount.filtered': '{filtered} of {total} devices',
        'networkMap.selection.devicesSelected': '{count, plural, one {# device selected} other {# devices selected}}',
        'networkMap.pendingIpChange': 'New IP soon: {ip}',

        'verdict.checking': 'Checking your network…',
        'verdict.warming': 'Collecting data after restart',
        'verdict.warmingDetail': 'The router has just started and its checks are still running. Results in about {minutes} min - a problem that is still there then will be shown.',
        'verdict.warmingChecks': '{ready} of {total} checks ready',
        'verdict.devicesOnline': '{online}/{total} devices online',
        'verdict.safeDetail': 'Your network is protected.',
        'overview.pill.filteringOn': 'Filtering on',
        'overview.pill.backupsOk': 'Backups OK',
        'overview.pill.upToDate': 'Up to date',
        'overview.pill.checks': 'Self-checks {passing}/{total}',
        'overview.pill.routerOk': 'Router OK',
        'overview.pill.routerBusy': 'Router busy',
        'overview.pill.routerHot': 'Router hot',
        'attention.title.wan_switch_pending': 'Confirm the internet port',
        'attention.title.dns_failopen': 'Website filtering is off',
        'attention.title.service_down': 'A router service is down',
        'attention.title.update_failed': 'Update failed',
        'attention.title.under_voltage': 'Power supply too weak',
        'attention.title.wan_down': 'No internet',
        'attention.title.internet_degraded': 'Internet unreliable',
        'attention.title.monitoring_unverified': 'Checks incomplete',
        'attention.title.cert_expiring': 'Certificate expiring',
        'attention.title.high_temperature': 'Router too hot',
        'attention.title.pending_devices': 'New device waiting',
        'attention.title.ips_isolated': 'Suspicious device cut off',
        'attention.title.guardian_requests': 'Unblock request',
        'attention.title.failing_checks': 'Self-check failing',
        'attention.title.zone_mismatch': 'Your device: wrong zone',
        'attention.title.reboot_pending': 'Restart needed',
        'attention.title.service_restarted': 'A service restarted',
        'attention.title.guard_reboot': 'Router restarted itself',
        'attention.title.backup_failed': 'Backup failed',
        'attention.title.backup_stale': 'Backup overdue',
        'attention.title.offsite_backup_failed': 'Off-device backup failed',
        'attention.title.offsite_backup_stale': 'Off-device backup overdue',
        'attention.title.restore_test_failed': 'Backup test failed',
        'attention.title.restore_test_stale': 'Backup test overdue',
        'attention.title.restore_test_missing': 'Backup not yet tested',
        'attention.title.ports_waiting': 'New network port',
        'attention.title.port_no_driver': 'Adapter without driver',
        'attention.title.packages_failed': 'Package update problem',
        'attention.title.throttled': 'Processor slowed down',
        'attention.title.update_available': 'Update available',
        'attention.title.isolated_devices': 'Devices in isolation',
        'attention.title.update_installing': 'Installing update',
        'attention.title.passkey_missing': 'Add a passkey',
        'verdict.safe': 'All good',
        'verdict.moreItems': '+{count} more to check',
        'verdict.sourcesFailed': 'Couldn\'t check: {names}',
        'verdict.attentionUnavailable': 'Some checks couldn\'t run',
        'verdict.internet.online': 'Connected',
        'verdict.internet.offline': 'No connection',
        'verdict.internet.unknown': 'Unknown',
        'verdict.internet.checking': 'Checking…',
        'nextAction.moreHidden': '…and {count} more.',

        'attention.dns_failopen': 'DNS is bypassing GADNET\'s filter: devices are online, but no block list applies.',
        'attention.service_down': 'A router service stopped and could not be restarted: {service}.',
        'attention.service_restarted': 'A router service stopped and was restarted ({count}x in the last hour): {service}.',
        'attention.guard_reboot': 'The router restarted itself at {time} because a service could not be recovered.',
        'attention.update_failed.failed': 'The last update failed. The router is still running the previous version.',
        'attention.update_failed.rolledBack': 'Update {version} did not work and was undone. The router is back on the previous version.',
        'attention.update_installing': 'An update is being installed. The panel may disconnect for a moment.',
        'attention.packages_failed': 'The last system package update had a problem.',
        'attention.packages_failed.result': 'Nightly system package update: {result}.',
        'attention.packages_failed.error': 'Nightly system package update: {result}. Reason: {error}',
        'attention.reboot_pending.at': 'The router will restart at {time} to finish the update.',
        'attention.reboot_pending.needed': 'The router needs a restart to finish the update.',
        'attention.update_available.feature': 'Update {version} is available.',
        'attention.update_available.security': 'Security update {version} is available. Install it soon.',
        'attention.update_available.scheduled': 'Update {version} will be installed in the next maintenance window.',
        'attention.under_voltage': 'The power supply is too weak, so the router may restart on its own. Use the official 27 W adapter.',
        'attention.high_temperature': 'The router is running hot ({temperature} °C). Give it more air.',
        'attention.throttled': 'The router\'s processor is slowing itself down to stay cool or within its power limit.',
        'attention.backup_failed': 'Last night\'s backup failed.',
        'attention.backup_stale': 'No backup has been made for {days} days.',
        'attention.offsite_backup_failed': 'The backup copy could not be sent off the router ({target}).',
        'attention.offsite_backup_stale': 'No backup copy has left the router for {days} days ({target}).',
        'attention.restore_test_failed': 'The weekly test of restoring the off-device backup failed.',
        'attention.restore_test_stale': 'The off-device backup has not been test-restored for {days} days.',
        'attention.restore_test_missing': 'The off-device backup has not been test-restored yet. The weekly test runs on Sunday night.',
        'attention.guardian_requests.one': '{username} asks to unblock {target}.',
        'attention.guardian_requests.many': '{count} unblock requests are waiting for you.',
        'attention.ips_isolated.one': 'A device was cut off after suspicious behaviour.',
        'attention.ips_isolated.many': '{count} devices were cut off after suspicious behaviour.',
        'attention.cert.server': 'the router\'s web certificate',
        'attention.cert.household': 'the household apps certificate',
        'attention.cta.dns': 'Open DNS filtering',
        'attention.cta.maintenance': 'Open maintenance',
        'attention.cta.updates': 'Open updates',
        'attention.cta.ports': 'Open network ports',
        'attention.wan_switch_pending': 'The internet port was moved to {name}. Confirm it on the Network ports page, or the change is undone.',
        'attention.ports_waiting.one': 'A new network port is waiting for a role: {names}.',
        'attention.ports_waiting.many': '{count} new network ports are waiting for a role: {names}.',
        'attention.port_no_driver': 'A USB network adapter ({usb_id}) has no driver on this router.',
        'attention.cta.network': 'Check connection',
        'attention.cta.guardian': 'Review requests',
        'attention.cta.threats': 'Open threat detection',
        'attention.source.updates': 'updates',
        'attention.source.dns_filter': 'DNS filtering',
        'attention.source.service_guard': 'router services',
        'attention.source.backups': 'backups',
        'attention.source.hardware': 'power and temperature',
        'attention.source.guardian': 'unblock requests',
        'attention.source.ips': 'threat blocks',
        'attention.source.certificates': 'certificates',
        'attention.service.gadnet': 'Main service',
        'attention.service.gadnet_worker': 'Background tasks',
        'attention.service.gadnet_enforcer': 'Rule enforcement',
        'attention.service.gadnet_browser_gateway': 'GADNET Browser gateway',
        'attention.service.redis': 'Database',
        'attention.service.unbound': 'DNS filtering',
        'attention.service.unbound_resolver': 'DNS resolver',
        'attention.service.dnsmasq': 'Address assignment (DHCP)',
        'attention.service.chronyd': 'Clock sync',

        'overview.noData': 'Checking your network…',
        'overview.safe': 'Everything looks fine right now.',
        'overview.conn.wifi': 'Wi-Fi',
        'overview.conn.ethernet': 'Ethernet',
        'overview.conn.unknown': 'Unknown',
        'bento.reorder.moved': 'Moved {title} to position {position} of {total}',

        'system.checks.checking': 'Checking…',
        'system.checks.passing': '{passing}/{total} checks passing',
        'system.checks.partialPassing': '{passing}/{total} passing - {failing} failing',
        'system.checks.failing': '{failing}/{total} checks failing',

        'health.unavailable': 'Health checks unavailable',
        'health.collecting': 'Collecting data after restart…',
        'health.fixLabel': 'Fix:',
        'health.check.firewall': 'Firewall',
        'health.check.bridges': 'Bridges',
        'health.check.redis': 'Redis',
        'health.check.security_monitor': 'Security',
        'health.check.wifi': 'WiFi',
        'health.check.unbound': 'DNS',
        'health.check.unbound_resolver': 'DNS resolver',
        'health.check.dnsmasq': 'DHCP',
        'health.status.healthy': 'Healthy',
        'health.status.degraded': 'Degraded',
        'health.status.unhealthy': 'Unhealthy',
        'health.status.unknown': 'Unknown',
        'health.status.initializing': 'Starting',
        'health.status.short.healthy': 'OK',
        'health.status.short.degraded': 'WARN',
        'health.status.short.warning': 'WARN',
        'health.status.short.error': 'ERR',
        'health.status.short.unhealthy': 'ERR',
        'health.status.short.down': 'DOWN',
        'health.status.short.initializing': 'INIT',
        'health.status.short.not_available': 'N/A',
        'health.status.short.disabled': 'OFF',
        'health.status.short.unknown': '?',
        'health.reason.firewall_disabled': 'Dynamic firewall is switched off by configuration.',
        'health.fix.firewall_disabled': 'Re-enable it (ZT_NET_ENABLE_DYNAMIC_FIREWALL=true) in the environment, then Settings → System Power → Restart Application.',
        'health.reason.iptables_probe_failed': 'Could not read the FORWARD chain: {stderr}',
        'health.fix.iptables_probe_failed': "Run 'doas iptables -S FORWARD' on the device; if it is refused, check the iptables permit in /etc/doas.conf and /var/log/gadnet/api.log.",
        'health.reason.ruleset_loading': 'Zone-aware ruleset is still loading (Stage 2 just entered).',
        'health.fix.ruleset_loading': "Wait up to a minute and refresh; if it persists run 'rc-service iptables-zones restart'.",
        'health.reason.forward_flushed': 'FORWARD chain has only {count} rules (expected at least {min}) — the ruleset may have been flushed.',
        'health.fix.forward_flushed': "Rebuild the ruleset: 'rc-service iptables-base restart' then 'rc-service iptables-zones restart', or Settings → System Power → Restart Application.",
        'health.reason.firewall_fallback': 'The firewall runs on its fallback rules; zone rules may not apply.',
        'health.fix.firewall_fallback': "Check that br-lan is up, then run 'rc-service iptables-base restart' and 'rc-service iptables-zones restart'. /var/log/messages names the cause.",
        'health.reason.domain_rules_off': 'Rules that match a domain name do not work: the installed dnsmasq cannot fill firewall sets.',
        'health.fix.domain_rules_off': "Run 'apk add dnsmasq-dnssec-nftset' and restart the router.",
        'health.reason.zone_chains_missing': 'Zone chains missing in the kernel: {chains}',
        'health.fix.zone_chains_missing': "Run 'rc-service iptables-zones restart' or re-save the affected zone under Admin → Zones; check /var/log/gadnet/api.log for ZONE_ chain errors.",
        'health.reason.bridges_partial_down': '{down} of {total} bridges down: {names}',
        'health.fix.bridges_partial_down': "Run 'rc-service bridge-interfaces restart'; verify the bridge names in config/system.conf (BRIDGE_LAN, *_BRIDGE) match 'ip link' and check /var/log/messages for bridge-interfaces.",
        'health.reason.bridges_all_down': 'All {total} monitored bridges are down: {names}',
        'health.fix.bridges_all_down': "Run 'rc-service bridge-interfaces restart'; if the bridges are missing entirely check /var/log/messages for the bridge-interfaces service.",
        'health.reason.latency_high': 'Redis round-trip took {latency} ms (limit 1000 ms).',
        'health.fix.latency_high': "Check CPU and memory on this dashboard and /var/log/redis/redis.log; if it persists run 'rc-service redis restart'.",
        'health.reason.circuit_open': 'Redis circuit breaker is open after repeated failures.',
        'health.fix.circuit_open': "Run 'rc-service redis status'; once Redis answers the breaker closes on its own within a minute, otherwise Settings → System Power → Restart Application.",
        'health.reason.rw_test_failed': 'Redis read/write self-test returned wrong data.',
        'health.fix.rw_test_failed': "Run 'rc-service redis restart' and check /var/log/redis/redis.log and /etc/redis.conf for maxmemory eviction.",
        'health.reason.connection_failed': 'Cannot reach Redis: {error}',
        'health.fix.connection_failed': "Run 'rc-service redis start' and check /var/log/redis/redis.log.",
        'health.reason.monitor_not_running': 'Real-time security monitor has sent no heartbeat in the last {ttl} s — it never started or its loop stopped.',
        'health.fix.monitor_not_running': "Settings → System Power → Restart Application; then check /var/log/gadnet/api.log for 'Starting real-time security monitoring' and 'Error in security monitoring loop'.",
        'health.reason.status_query_failed': 'Security monitor status query failed: {error}',
        'health.fix.status_query_failed': "The monitor itself is alive; check the Redis row above and /var/log/gadnet/api.log for 'Error getting security status'.",
        'health.reason.interface_missing': 'Wireless interface {interface} is not present.',
        'health.fix.interface_missing': 'Optional: if this router should serve WiFi, check the adapter and WLAN_INTERFACE in config/system.conf.',
        'health.reason.hostapd_not_running': 'Interface {interface} is up but hostapd is not running.',
        'health.fix.hostapd_not_running': "Run 'rc-service hostapd restart' or re-save the configuration under Admin → WiFi; check /var/log/messages for hostapd errors.",
        'health.reason.interface_down': 'Wireless interface {interface} is {operstate}.',
        'health.fix.interface_down': "Run 'ip link set {interface} up' and 'rc-service hostapd restart'; check /etc/hostapd/hostapd.conf and /var/log/messages.",
        'health.reason.operstate_unreadable': 'Cannot read the operational state of {interface}.',
        'health.fix.operstate_unreadable': "Check 'cat /sys/class/net/{interface}/operstate' on the device.",
        'health.reason.control_unavailable': 'Unbound is running but unbound-control cannot reach it.',
        'health.fix.control_unavailable': "Check remote-control and the control certificates in /etc/unbound/unbound.conf ('unbound-control-setup'), then 'rc-service unbound restart'.",
        'health.reason.control_binary_missing': 'Unbound is running but unbound-control is not installed.',
        'health.fix.control_binary_missing': 'Install the unbound package that ships unbound-control (see build-lib/alpine-packages.sh); DNS itself may still be working.',
        'health.reason.unbound_not_running': 'Unbound is not responding and no process is running.',
        'health.fix.unbound_not_running': "Run 'rc-service unbound start'; check /var/log/unbound/unbound.log and 'unbound-checkconf'.",
        'health.reason.resolver_not_running': 'The DNS resolver (DoT, DNSSEC) is not answering, so lookups fail.',
        'health.fix.resolver_not_running': "Run 'rc-service unbound-resolver start'; check /var/log/unbound/resolver.log.",
        'health.reason.control_timeout': 'unbound-control did not answer within 2 s.',
        'health.fix.control_timeout': "Check load on the device and run 'rc-service unbound restart'.",
        'health.reason.not_installed': 'Unbound is not installed.',
        'health.fix.not_installed': "Install the unbound package and start it with 'rc-service unbound start'.",
        'health.reason.dnsmasq_not_running': 'dnsmasq (DHCP) is not running.',
        'health.fix.dnsmasq_not_running': "Run 'rc-service dnsmasq start'; check /var/log/dnsmasq.log and 'rc-service dnsmasq checkconfig'.",
        'health.reason.check_exception': 'The check itself crashed: {error}',
        'health.fix.check_exception': 'Check /var/log/gadnet/api.log for the traceback, then Settings → System Power → Restart Application.',

        'zones.popup.loading': 'Loading…',
        'zones.popup.empty': 'No devices',
        'zones.popup.error': 'Failed to load devices',
        'zones.popup.devices': 'devices',

        'nextAction.empty': 'All clear. No action needed.',
        'nextAction.pendingDevices1': 'A new device is waiting for approval.',
        'nextAction.pendingDevicesN': '{count} devices are waiting for approval.',
        'nextAction.isolatedDevices1': 'A device is in isolation: it can use the internet but cannot see your other devices. Approve it into a group or block it.',
        'nextAction.isolatedDevicesN': '{count} devices are in isolation: they can use the internet but cannot see your other devices. Approve them into a group or block them.',
        'nextAction.cta.reviewDevices': 'Review devices',
        'dashboard.verdictChip.isolatedReview': '{count} in isolation - review',
        'nextAction.failingCheck1': 'Health check {name} is failing.',
        'nextAction.failingCheck1Reason': 'Health check {name} is failing: {reason}',
        'nextAction.failingCheckN': 'Network checks need attention: {names}.',
        'nextAction.zoneMismatch': 'Your device ({ip}) is outside the admin zone range ({range}).',
        'nextAction.certExpiring': 'Certificate {name} expires in {days} days.',
        'nextAction.cta.renew': 'Renew',
        'nextAction.passkeyMissing': 'You sign in with a certificate. Adding a passkey gives you a second way in if this device is lost.',
        'nextAction.cta.addPasskey': 'Add passkey',
        'nextAction.cta.later': 'Later',
        'nextAction.previous': 'Previous task',
        'nextAction.next': 'Next task',
        'nextAction.position': '{current} of {total}',
        'nextAction.cta.review': 'Review',
        'nextAction.cta.viewChecks': 'View checks',
        'nextAction.cta.viewDevice': 'View device',

        'dns.protocol.settingUpdated': 'Setting updated. Click "Apply" to activate.',
        'dns.protocol.settingUpdateFailed': 'Failed to update setting',
        'dns.protocol.zonesApplyHint': 'Saved. Press Apply Configuration to put the zone selection into effect.',
        'dns.protocol.presetAddFailed': 'Failed to add preset',
        'dns.protocol.resolverToggleFailed': 'Failed to toggle resolver',
        'dns.protocol.resolverDeleteConfirm': 'Delete this resolver?',
        'dns.protocol.resolverDeleted': 'Resolver deleted',
        'dns.protocol.resolverDeleteFailed': 'Failed to delete resolver',
        'dns.protocol.modalEditResolver': 'Edit Resolver',
        'dns.protocol.modalAddResolver': 'Add Resolver',
        'dns.protocol.publicIpWarning': 'WARNING: {address} is a public DNS provider.\n\nAdding this resolver means the operator of {address} can see every DNS query the router makes for every device on this network.\n\nContinue?',
        'dns.protocol.resolverSaveCanceled': 'Resolver save canceled',
        'dns.protocol.resolverUpdated': 'Resolver updated',
        'dns.protocol.resolverAdded': 'Resolver added',
        'dns.protocol.resolverSaveFailed': 'Failed to save resolver',
        'dns.protocol.domainAddFailed': 'Failed to add domain',
        'dns.protocol.domainRemoveFailed': 'Failed to remove domain',
        'dns.protocol.applying': 'Applying...',
        'dns.protocol.applySuccess': 'Configuration applied successfully!',
        'dns.protocol.applyFailed': 'Apply failed',
        'dns.protocol.applyRateLimited': 'Rate limited. Please wait before trying again.',
        'dns.protocol.applyConfigurationBtn': 'Apply Configuration',
        'dns.protocol.applyError': 'Failed to apply configuration',
        'dns.protocol.healthCheckResult': 'Health check: {healthy}/{total} resolvers healthy',
        'dns.protocol.healthCheckFailed': 'Health check failed',
        'dns.protocol.trustAnchorUpdated': 'Trust anchor updated',
        'dns.protocol.trustAnchorFailed': 'Failed to update trust anchor',
        'dns.protocol.statusDot': 'DoT',
        'dns.protocol.statusPlain': 'Plain',
        'dns.protocol.statusStrict': 'Strict',
        'dns.protocol.statusPermissive': 'Permissive',
        'dns.protocol.statusDisabled': 'Disabled',
        'dns.protocol.tlsValid': 'Valid',
        'dns.protocol.tlsInvalid': 'Invalid',
        'dns.protocol.trustAnchorPresent': 'Present',
        'dns.protocol.trustAnchorMissing': 'Missing',
        'dns.protocol.badgeRequired': 'required',
        'dns.protocol.probeStatus.ok': 'Probe OK',
        'dns.protocol.probeStatus.failed': 'Probe failed',
        'dns.protocol.probeStatus.disabled': 'Probe disabled',
        'dns.protocol.probeStatus.skipped': 'Probe skipped',
        'dns.protocol.bridge.active': 'Active',
        'dns.protocol.bridge.skipped': 'Skipped (missing system.conf key)',
        'dns.protocol.auditEventsEmpty': 'No recent apply events.',

        'device.label.unknown': 'Unknown device',
        'device.label.deviceSuffix': 'Device {suffix}',

        'devices.count': '{count, plural, one {# device} other {# devices}}',
        'sessions.active': '{count, plural, one {# active session} other {# active sessions}}',
        'time.remaining': '{hours, plural, =0 {} one {# hour } other {# hours }}{minutes, plural, =0 {} one {# minute} other {# minutes}}',
        'user.greeting': '{gender, select, male {Welcome, Mr. {name}} female {Welcome, Ms. {name}} other {Welcome, {name}}}',
        'position.ordinal': '{position, selectordinal, one {#st} two {#nd} few {#rd} other {#th}} position',
        'zone.devices': 'Zone contains {count, plural, =0 {no devices} one {# device} other {# devices}}',
        'connection.status': '{status, select, success {Successfully connected to {target}} failed {Failed to connect to {target}} pending {Connecting to {target}...} other {Unknown connection status}}',
        'data.transfer': 'Transferred {bytes} of data in {duration}',
        'files.selected': '{count, plural, =0 {No files selected} one {# file selected} other {# files selected}}',
        'dnsFilter.toast.initFailed': 'Failed to initialize DNS Filter page',
        'dnsFilter.toast.loadSourcesFailed': 'Failed to load sources',
        'dnsFilter.toast.sourceAdded': 'Source added',
        'dnsFilter.toast.sourceUpdated': 'Source updated',
        'dnsFilter.toast.sourceRefreshed': 'Source refreshed',
        'dnsFilter.toast.sourceDeleted': 'Source deleted',
        'dnsFilter.toast.loadDomainsFailed': 'Failed to load domains',
        'dnsFilter.toast.invalidDomainFormat': 'Invalid domain format. Use a fully qualified domain (e.g., example.com).',
        'dnsFilter.toast.domainAdded': 'Domain added. DNS filter will update automatically.',
        'dnsFilter.toast.noValidDomains': 'No valid domains entered',
        'dnsFilter.toast.maxDomainsImport': 'Maximum 1,000 domains per import - use a named list for more',
        'dnsFilter.toast.bulkImported': 'Imported {added} domains ({errors} errors)',
        'dnsFilter.toast.domainDeleted': 'Domain deleted. DNS filter will update automatically.',
        'dnsFilter.toast.loadZonesFailed': 'Failed to load zone configurations',
        'dnsFilter.toast.zoneApplied': 'Configuration applied for zone "{zoneId}"',
        'dnsFilter.toast.allZonesApplied': 'Configuration applied to all zones',
        'dnsFilter.toast.overrideRemoved': 'Override removed',
        'dnsFilter.toast.selectDevice': 'Please select a device',
        'dnsFilter.toast.deviceOverrideSaved': 'Device override saved',
        'dnsFilter.toast.policyCreated': 'Policy created',
        'dnsFilter.toast.policyUpdated': 'Policy updated',
        'dnsFilter.toast.policyDeleted': 'Policy deleted',
        'dnsFilter.toast.selectScope': 'Please select a scope',
        'dnsFilter.toast.policyAssigned': 'Policy assigned',
        'dnsFilter.toast.listCreated': 'List created',
        'dnsFilter.toast.listUpdated': 'List updated',
        'dnsFilter.toast.listDeleted': 'List deleted',
        'dnsFilter.toast.assignmentCreated': 'Assignment created',
        'dnsFilter.toast.assignmentDeleted': 'Assignment deleted',
        'dnsFilter.toast.conditionalFieldsRequired': 'Name, trigger domains, and blocked domains are required',
        'dnsFilter.toast.ruleCreated': 'Rule created',
        'dnsFilter.toast.ruleUpdated': 'Rule updated',
        'dnsFilter.toast.ruleDeleted': 'Rule deleted',
        'dnsFilter.toast.rulePresetCreated': 'Rule created from preset',
        'dnsFilter.toast.ruleActivated': 'Rule activated',
        'dnsFilter.toast.protectionDeactivated': 'Protection deactivated',
        'dnsFilter.confirm.applyAllTitle': 'Apply All Zones',
        'dnsFilter.confirm.applyAllBody': 'This will regenerate DNS filter configuration for all zones and reload the DNS server. Continue?',
        'dnsFilter.confirm.applyAllConfirm': 'Apply All',
        'dnsFilter.confirm.cancel': 'Cancel',
        'dnsFilter.schedule.timezoneLabel': 'Timezone',
        'dnsFilter.schedule.addRange': '+ Add range',
        'dnsFilter.schedule.removeRange': 'Remove range',
        'dnsFilter.schedule.day.monday': 'Monday',
        'dnsFilter.schedule.day.tuesday': 'Tuesday',
        'dnsFilter.schedule.day.wednesday': 'Wednesday',
        'dnsFilter.schedule.day.thursday': 'Thursday',
        'dnsFilter.schedule.day.friday': 'Friday',
        'dnsFilter.schedule.day.saturday': 'Saturday',
        'dnsFilter.schedule.day.sunday': 'Sunday',
        'dnsFilter.button.blockNow': 'Block Now',
        'dnsFilter.button.blockNowTitle': 'Block a domain for this device',
        'dnsFilter.modal.blockNow.title': 'Block domain for device',
        'dnsFilter.modal.blockNow.label': 'Domain to block on {device}',
        'dnsFilter.modal.blockNow.placeholder': 'example.com',
        'dnsFilter.modal.blockNow.confirm': 'Block Now',
        'dnsFilter.toast.blockNowSuccess': 'Domain {domain} blocked for device',
        'dnsFilter.toast.blockNowAlready': 'Domain {domain} was already blocked for this device',
        'dnsFilter.toast.blockNowFailed': 'Failed to block domain: {error}',
        'dnsFilter.toast.blockNowInvalid': 'Invalid domain (must be 2-253 characters)',
        'admin.bottomBar.selectZone': 'Select zone',
        'admin.audit.announceLoaded': 'Loaded {n} entries',
        'audit.time': 'Time',
        'audit.event': 'Event',
        'audit.severity': 'Severity',
        'audit.details': 'Details',
        'audit.toggleDetails': 'Show details',
        'audit.toggleHide': 'Hide details',
    });

    constructor() {
        this.#locale = this.#detectLocale();
        this.#translations[this.#fallbackLocale] = this.#defaultTranslations;
        this.#adoptPreloadedCatalog();
        try { localStorage.removeItem('gadnet-locale'); } catch (_e) { }
    }

    #detectLocale() {
        const htmlLang = document.documentElement.lang;
        return htmlLang ? htmlLang.split('-')[0].toLowerCase() : 'en';
    }

    #adoptPreloadedCatalog() {
        if (this.#locale === this.#fallbackLocale) return;
        let catalog = (typeof window !== 'undefined') ? window.__GADNET_I18N_CATALOG__ : null;
        if (!catalog && typeof document !== 'undefined' && typeof document.getElementById === 'function') {
            const node = document.getElementById('gadnet-i18n-catalog');
            if (node) {
                try { catalog = JSON.parse(node.textContent || '{}'); } catch (_e) { catalog = null; }
            }
        }
        if (catalog && typeof catalog === 'object') {
            this.#translations[this.#locale] = { ...this.#defaultTranslations, ...catalog };
            this.#loadedLocales.add(this.#locale);
        }
    }

    get locale() {
        return this.#locale;
    }

    async setLocale(locale) {
        const normalizedLocale = locale.toLowerCase().split('-')[0];
        this.#locale = normalizedLocale;

        if (!this.#loadedLocales.has(normalizedLocale) && normalizedLocale !== this.#fallbackLocale) {
            await this.#loadTranslations(normalizedLocale);
        }

        window.dispatchEvent(new CustomEvent('gadnet:locale-changed', {
            detail: { locale: normalizedLocale }
        }));
    }

    async #loadTranslations(locale) {
        try {
            const response = await fetch(`/static/data/i18n/${locale}/messages.json`);
            if (response.ok) {
                const translations = await response.json();
                this.#translations[locale] = { ...this.#defaultTranslations, ...translations };
                this.#loadedLocales.add(locale);
            }
        } catch (error) {
            console.warn(`[I18n] Failed to load translations for locale: ${locale}`, error);
        }
    }

    t(key, fallbackOrParams = {}, params = {}) {
        let fallback = null;
        if (typeof fallbackOrParams === 'string') {
            fallback = fallbackOrParams;
        } else if (fallbackOrParams && typeof fallbackOrParams === 'object') {
            params = fallbackOrParams;
        }

        let translation = this.#translations[this.#locale]?.[key];

        if (!translation && this.#locale !== this.#fallbackLocale) {
            translation = this.#translations[this.#fallbackLocale]?.[key];
        }

        if (!translation) {
            if (fallback !== null) {
                return this.#interpolate(fallback, params);
            }
            console.warn(`[I18n] Missing translation for key: ${key}`);
            return key;
        }

        return this.#interpolate(translation, params);
    }

    #interpolate(str, params) {
        const fill = (s) => s.replace(/\{(\w+)\}/g, (match, key) => {
            return Object.hasOwn(params, key) ? params[key] : match;
        });
        if (/\{\s*\w+\s*,\s*(plural|select|selectordinal)\s*,/.test(str)) {
            return fill(this.formatMessage(str, params || {}));
        }
        return fill(str);
    }

    formatNumber(value, options = {}) {
        try {
            return new Intl.NumberFormat(this.#locale, options).format(value);
        } catch {
            return String(value);
        }
    }

    formatDate(value, options = {}) {
        try {
            const date = value instanceof Date ? value : new Date(value);
            return new Intl.DateTimeFormat(this.#locale, options).format(date);
        } catch {
            return String(value);
        }
    }

    formatRelativeTime(value, now = new Date()) {
        try {
            const date = value instanceof Date ? value : new Date(value);
            const diffMs = date.getTime() - now.getTime();
            const diffSecs = Math.round(diffMs / 1000);
            const diffMins = Math.round(diffSecs / 60);
            const diffHours = Math.round(diffMins / 60);
            const diffDays = Math.round(diffHours / 24);

            const rtf = new Intl.RelativeTimeFormat(this.#locale, { numeric: 'auto' });

            if (Math.abs(diffSecs) < 60) {
                return rtf.format(diffSecs, 'second');
            } else if (Math.abs(diffMins) < 60) {
                return rtf.format(diffMins, 'minute');
            } else if (Math.abs(diffHours) < 24) {
                return rtf.format(diffHours, 'hour');
            } else {
                return rtf.format(diffDays, 'day');
            }
        } catch {
            return String(value);
        }
    }

    plural(count, forms) {
        try {
            const pr = new Intl.PluralRules(this.#locale);
            const rule = pr.select(count);
            return forms[rule] || forms.other || forms.one || '';
        } catch {
            return count === 1 ? (forms.one || '') : (forms.other || '');
        }
    }

    formatMessage(message, params = {}) {
        if (!message || typeof message !== 'string') {
            return message || '';
        }

        let result = message.replace(/\{(\w+)\}/g, (match, key) => {
            if (Object.hasOwn(params, key) && !message.includes(`{${key},`)) {
                return String(params[key]);
            }
            return match;
        });

        result = this.#processICUPatterns(result, params);

        return result;
    }

    #processICUPatterns(message, params) {
        const icuPattern = /\{(\w+),\s*(plural|select|selectordinal),\s*([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}/g;

        return message.replace(icuPattern, (match, varName, type, options) => {
            const value = params[varName];

            if (value === undefined) {
                console.warn(`[I18n] Missing parameter for ICU pattern: ${varName}`);
                return match;
            }

            switch (type) {
                case 'plural':
                    return this.#formatPlural(value, options);
                case 'select':
                    return this.#formatSelect(value, options);
                case 'selectordinal':
                    return this.#formatSelectOrdinal(value, options);
                default:
                    return match;
            }
        });
    }

    #formatPlural(count, options) {
        const numericCount = Number(count);
        const forms = this.#parseICUOptions(options);

        if (forms[`=${numericCount}`]) {
            return forms[`=${numericCount}`].replace(/#/g, String(numericCount));
        }

        try {
            const pr = new Intl.PluralRules(this.#locale);
            const rule = pr.select(numericCount);

            const template = forms[rule] || forms.other || '';
            return template.replace(/#/g, this.formatNumber(numericCount));
        } catch {
            const template = forms.other || forms.one || '';
            return template.replace(/#/g, String(numericCount));
        }
    }

    #formatSelect(value, options) {
        const forms = this.#parseICUOptions(options);
        const strValue = String(value).toLowerCase();

        return forms[strValue] || forms.other || '';
    }

    #formatSelectOrdinal(count, options) {
        const numericCount = Number(count);
        const forms = this.#parseICUOptions(options);

        try {
            const pr = new Intl.PluralRules(this.#locale, { type: 'ordinal' });
            const rule = pr.select(numericCount);

            const template = forms[rule] || forms.other || '';
            return template.replace(/#/g, String(numericCount));
        } catch {
            const template = forms.other || '';
            return template.replace(/#/g, String(numericCount));
        }
    }

    #parseICUOptions(optionsStr) {
        const result = {};
        const optionPattern = /(=?\w+)\s*\{([^{}]*)\}/g;
        let match;

        while ((match = optionPattern.exec(optionsStr)) !== null) {
            const [, key, value] = match;
            result[key] = value.trim();
        }

        return result;
    }

    formatList(items, options = { type: 'conjunction' }) {
        try {
            const lf = new Intl.ListFormat(this.#locale, options);
            return lf.format(items);
        } catch {
            if (options.type === 'disjunction') {
                return items.join(' or ');
            }
            return items.join(', ');
        }
    }

    formatDisplayName(code, options = { type: 'language' }) {
        try {
            const dn = new Intl.DisplayNames(this.#locale, options);
            return dn.of(code) || code;
        } catch {
            return code;
        }
    }

    formatCurrency(amount, currency = 'USD', options = {}) {
        try {
            return new Intl.NumberFormat(this.#locale, {
                style: 'currency',
                currency,
                ...options
            }).format(amount);
        } catch {
            return `${currency} ${amount}`;
        }
    }

    formatBytes(bytes, options = {}) {
        const { binary = false, decimals = 2 } = options;
        const base = binary ? 1024 : 1000;
        const units = binary
            ? ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']
            : ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];

        if (bytes === 0) return '0 B';

        const i = Math.floor(Math.log(Math.abs(bytes)) / Math.log(base));
        const value = bytes / Math.pow(base, i);

        return `${this.formatNumber(value, { maximumFractionDigits: decimals })} ${units[i]}`;
    }

    formatDuration(seconds, options = { style: 'long' }) {
        const { style = 'long' } = options;

        const hours = Math.floor(seconds / 3600);
        const minutes = Math.floor((seconds % 3600) / 60);
        const secs = seconds % 60;

        try {
            if (typeof Intl.DurationFormat !== 'undefined') {
                const df = new Intl.DurationFormat(this.#locale, { style });
                return df.format({ hours, minutes, seconds: secs });
            }

            const parts = [];
            const rtf = new Intl.RelativeTimeFormat(this.#locale, { numeric: 'always', style });

            if (hours > 0) {
                parts.push(this.formatNumber(hours) + (style === 'long' ? ' hour' + (hours !== 1 ? 's' : '') : 'h'));
            }
            if (minutes > 0) {
                parts.push(this.formatNumber(minutes) + (style === 'long' ? ' minute' + (minutes !== 1 ? 's' : '') : 'm'));
            }
            if (secs > 0 || parts.length === 0) {
                parts.push(this.formatNumber(secs) + (style === 'long' ? ' second' + (secs !== 1 ? 's' : '') : 's'));
            }

            return parts.join(' ');
        } catch {
            return `${hours}:${String(minutes).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
        }
    }
}

const i18n = new I18n();

const t = (key, fallbackOrParams, params) => i18n.t(key, fallbackOrParams, params);
const setLocale = (locale) => i18n.setLocale(locale);
const getLocale = () => i18n.locale;
const formatNumber = (value, options) => i18n.formatNumber(value, options);
const formatDate = (value, options) => i18n.formatDate(value, options);
const formatRelativeTime = (value, now) => i18n.formatRelativeTime(value, now);
const plural = (count, forms) => i18n.plural(count, forms);

const formatMessage = (message, params) => i18n.formatMessage(message, params);
const formatList = (items, options) => i18n.formatList(items, options);
const formatDisplayName = (code, options) => i18n.formatDisplayName(code, options);
const formatCurrency = (amount, currency, options) => i18n.formatCurrency(amount, currency, options);
const formatBytes = (bytes, options) => i18n.formatBytes(bytes, options);
const formatDuration = (seconds, options) => i18n.formatDuration(seconds, options);

if (typeof window !== 'undefined') {
    window.I18n = I18n;
    window.i18n = i18n;
    window.t = t;
    window.setLocale = setLocale;
    window.getLocale = getLocale;
    window.formatNumber = formatNumber;
    window.formatDate = formatDate;
    window.formatRelativeTime = formatRelativeTime;
    window.formatMessage = formatMessage;
    window.formatList = formatList;
    window.formatDisplayName = formatDisplayName;
    window.formatCurrency = formatCurrency;
    window.formatBytes = formatBytes;
    window.formatDuration = formatDuration;

    window.i18nReady = (i18n.locale && i18n.locale !== 'en')
        ? Promise.resolve().then(function () { return i18n.setLocale(i18n.locale); }).catch(function () {})
        : Promise.resolve();
}
