(function() {
    'use strict';

    const LINES = `
auth_success|S|Ktoś zalogował się do routera|Someone signed in to the router
admin_login|S|Administrator zalogował się|Administrator signed in
webauthn_authentication_success|S|Zalogowano kluczem dostępu|Signed in with a passkey
2fa_verified|S|Potwierdzono logowanie drugim krokiem|Sign-in confirmed with a second step
cert_2fa_verified|S|Zalogowano certyfikatem i PIN-em|Signed in with a certificate and PIN
certificate_pin_success|S|Podano poprawny PIN do certyfikatu|Correct certificate PIN entered
certificate_2fa_passkey_complete|S|Zalogowano certyfikatem i kluczem dostępu|Signed in with a certificate and a passkey
certificate_2fa_required|S|Poproszono o drugi krok logowania|A second sign-in step was requested
account_unlock|C|Odblokowano konto po nieudanych logowaniach|An account was unlocked after failed sign-ins
auth_failure|W|Nieudana próba logowania|Failed sign-in attempt
certificate_pin_failed|W|Podano zły PIN do certyfikatu|Wrong certificate PIN entered
certificate_authentication_failed|W|Nieudane logowanie certyfikatem|Certificate sign-in failed
certificate_verification_failed|W|Nie potwierdzono certyfikatu urządzenia|Device certificate was not confirmed
certificate_login_denied_no_2fa|W|Odmówiono logowania bez drugiego kroku|Sign-in without a second step was refused
webauthn_recovery_code_used|W|Zalogowano kodem odzyskiwania|Signed in with a recovery code
webauthn_recovery_code_invalid|W|Podano zły kod odzyskiwania|Wrong recovery code entered
webauthn_rate_limit_exceeded|W|Zbyt wiele prób logowania kluczem dostępu|Too many passkey sign-in attempts
token_refresh_brute_force|W|Podejrzanie wiele prób przedłużenia logowania|Suspiciously many attempts to extend a sign-in
blacklisted_token_refresh_attempt|W|Próba użycia zakończonej sesji|Attempt to use an ended session
token_refresh_failed|I|Logowanie wygasło, trzeba zalogować się ponownie|A sign-in expired and must be repeated
session_created|S|Rozpoczęto sesję w panelu|Panel session started
setup_session_created|I|Rozpoczęto konfigurację routera|Router setup started
session_terminated|I|Zakończono sesję w panelu|Panel session ended
member_session_ended|I|Domownik wylogował się|A household member signed out
user_logout_initiated|I|Wylogowano z panelu|Signed out of the panel
user_force_logout|C|Administrator wylogował użytkownika|Administrator signed a user out
screen_unlocked|S|Odblokowano ekran panelu|Panel screen unlocked
ssh_login|W|Ktoś zalogował się do systemu routera (SSH)|Someone signed in to the router system (SSH)
ssh_access_enabled|C|Włączono dostęp techniczny do routera (SSH)|Technical access to the router (SSH) turned on
ssh_access_disabled|C|Wyłączono dostęp techniczny do routera (SSH)|Technical access to the router (SSH) turned off
ssh_key_added|C|Dodano klucz do dostępu technicznego (SSH)|Technical access key (SSH) added
ssh_key_removed|C|Usunięto klucz do dostępu technicznego (SSH)|Technical access key (SSH) removed
ssh_access_change_refused|W|Odmówiono zmiany dostępu technicznego (SSH)|Change of technical access (SSH) refused
authorization_failure|W|Ktoś próbował wejść tam, gdzie nie ma uprawnień|Someone tried to open something they have no access to
emergency_access_attempt|W|Próba użycia dostępu awaryjnego|Emergency access was attempted
admin_emergency_recovery_success|W|Odzyskano dostęp administratora|Administrator access was recovered
admin_emergency_recovery_failed|W|Nieudana próba odzyskania dostępu administratora|Administrator recovery attempt failed
admin_user_created|C|Utworzono konto administratora|Administrator account created
user_created|C|Dodano konto domownika|Household account created
user_updated|C|Zmieniono konto domownika|Household account changed
user_deleted|C|Usunięto konto domownika|Household account deleted
user_enabled|C|Włączono konto domownika|Household account turned on
user_disabled|C|Wyłączono konto domownika|Household account turned off
user_role_changed|C|Zmieniono uprawnienia użytkownika|User permissions changed
user_policy_roles_changed|C|Zmieniono rolę domownika|Household role changed
user_passkey_reset|C|Skasowano klucze dostępu użytkownika|A user's passkeys were reset
user_credentials_wiped|C|Usunięto wszystkie sposoby logowania użytkownika|All sign-in methods of a user were removed
user_consent_changed|C|Zmieniono zgodę na przetwarzanie danych|Data consent changed
password_change|C|Zmieniono hasło|Password changed
policy_role_created|C|Dodano rolę domowników|Household role added
policy_role_cloned|C|Skopiowano rolę domowników|Household role copied
policy_role_updated|C|Zmieniono zasady roli domowników|Rules of a household role changed
policy_role_deleted|C|Usunięto rolę domowników|Household role deleted
policy_role_reset|C|Przywrócono domyślne zasady roli|Role rules reset to defaults
passkey_registered|C|Dodano klucz dostępu do logowania|Sign-in passkey added
mobile_passkey_registered|C|Dodano klucz dostępu w telefonie|Passkey added on a phone
member_passkey_enrolled|C|Domownik dodał swój klucz dostępu|A household member added a passkey
admin_passkey_added_on_device|C|Dodano klucz dostępu administratora|Administrator passkey added
passkey_registration_started|I|Rozpoczęto dodawanie klucza dostępu|Adding a passkey was started
passkey_registration_failed|F|Nie udało się dodać klucza dostępu|A passkey could not be added
webauthn_registration_failed|F|Nie udało się dodać klucza dostępu|A passkey could not be added
passkey_revoked|C|Usunięto klucz dostępu|Passkey removed
credential_removed|C|Usunięto klucz dostępu|Passkey removed
credential_updated|C|Zmieniono nazwę klucza dostępu|Passkey renamed
credential_set_primary|C|Ustawiono główny klucz dostępu|Main passkey chosen
passkey_revocation_failed|F|Nie udało się usunąć klucza dostępu|A passkey could not be removed
passkey_expiring_soon|W|Klucz dostępu wkrótce wygaśnie|A passkey expires soon
webauthn_recovery_codes_generated|C|Utworzono nowe kody odzyskiwania|New recovery codes created
recovery_codes_generated|C|Utworzono nowe kody odzyskiwania|New recovery codes created
seed_phrase_generated|C|Utworzono słowa do odzyskiwania dostępu|Recovery words created
seed_phrase_replaced|C|Zmieniono słowa do odzyskiwania dostępu|Recovery words replaced
wifi_password_retrieved|W|Wyświetlono hasło Wi-Fi|Wi-Fi password was viewed
wifi_password_generated|C|Utworzono nowe hasło Wi-Fi|New Wi-Fi password created
wifi_config_update|C|Zmieniono ustawienia Wi-Fi|Wi-Fi settings changed
wifi_config_changed|C|Zmieniono ustawienia Wi-Fi|Wi-Fi settings changed
wifi_profile_downloaded|I|Pobrano profil Wi-Fi na urządzenie|Wi-Fi profile downloaded to a device
wifi_failed_auth_threshold_exceeded|W|Ktoś wiele razy podał złe hasło Wi-Fi|A wrong Wi-Fi password was entered many times
wifi_potential_mac_spoofing|W|Urządzenie w Wi-Fi może udawać inne|A Wi-Fi device may be posing as another one
wifi_ap_client_cannot_authenticate|W|Urządzenie nie może połączyć się z Wi-Fi|A device cannot join the Wi-Fi
wifi_wpa3_downgraded_unsupported_radio|I|Wi-Fi działa ze starszym zabezpieczeniem (WPA2)|Wi-Fi uses the older protection (WPA2)
device_authorized|C|Wpuszczono urządzenie do sieci|A device was allowed on the network
device_access_granted|C|Wpuszczono urządzenie do sieci|A device was allowed on the network
admin_device_confirmed|C|Potwierdzono urządzenie administratora|Administrator device confirmed
admin_device_denied|C|Odrzucono urządzenie administratora|Administrator device rejected
admin_device_recognized|A|Router rozpoznał telefon administratora|The router recognised the administrator's phone
device_blocked|C|Zablokowano urządzenie|A device was blocked
device_block_failed|F|Nie udało się zablokować urządzenia|A device could not be blocked
device_revoked|C|Odebrano urządzeniu dostęp|A device lost its access
blocked_device_access_attempt|B|Zablokowane urządzenie próbowało się połączyć|A blocked device tried to connect
device_isolated|C|Odcięto urządzenie od reszty sieci|A device was cut off from the rest of the network
device_auto_isolated|B|Router sam odciął podejrzane urządzenie|The router cut off a suspicious device
device_auto_isolation_failed|W|Router nie zdołał odciąć podejrzanego urządzenia|The router could not cut off a suspicious device
ips_device_released|C|Przywrócono urządzeniu dostęp do sieci|A device got its network access back
device_zone_assigned|C|Przeniesiono urządzenie do strefy|A device was moved to a zone
admin_device_zone_assigned|A|Urządzenie administratora trafiło do swojej strefy|The administrator's device joined its zone
device_identity_transition|A|Urządzenie dostało nowy adres w sieci|A device got a new network address
device_ip_changed|A|Urządzenie dostało nowy adres w sieci|A device got a new network address
device_static_ip_set|C|Ustawiono stały adres urządzenia|A fixed address was set for a device
device_static_ip_cleared|C|Usunięto stały adres urządzenia|A device's fixed address was removed
device_rename|C|Zmieniono nazwę urządzenia|A device was renamed
device_update|C|Zmieniono dane urządzenia|Device details changed
device_tag_added|C|Oznaczono urządzenie etykietą|A label was added to a device
device_tag_removed|C|Usunięto etykietę urządzenia|A device label was removed
device_assign_owner|C|Zmieniono właściciela urządzenia|A device got a new owner
device_ownership_transferred|C|Zmieniono właściciela urządzenia|A device got a new owner
device_ownership_removed|C|Urządzenie nie ma już właściciela|A device no longer has an owner
device_merge_proposed|I|Dwa wpisy mogą być tym samym urządzeniem|Two entries may be the same device
device_merge_accepted|C|Połączono dwa wpisy jednego urządzenia|Two entries of one device were merged
device_merge_dismissed|C|Pozostawiono dwa osobne urządzenia|Two devices were kept separate
device_connection_rule_created|C|Dodano regułę połączeń między urządzeniami|Rule for connections between devices added
connection_rule_created|C|Dodano regułę połączeń między urządzeniami|Rule for connections between devices added
device_connection_rule_deleted|C|Usunięto regułę połączeń między urządzeniami|Rule for connections between devices removed
dhcp_lease_issued|A|Urządzenie połączyło się z siecią|A device joined the network
dhcp_lease_renewed|A|Urządzenie nadal jest w sieci|A device is still on the network
dhcp_lease_released|A|Urządzenie odłączyło się od sieci|A device left the network
dhcp_lease_expired|A|Urządzenia od dawna nie ma w sieci|A device has been away from the network for a while
dhcp_lease_removed|C|Usunięto adres urządzenia z listy|A device address was removed from the list
dhcp_decline|I|Urządzenie nie przyjęło adresu w sieci|A device did not accept its network address
dhcp_lease_declined|I|Urządzenie nie przyjęło adresu w sieci|A device did not accept its network address
zone_created|C|Utworzono strefę|Zone created
zone_update|C|Zmieniono ustawienia strefy|Zone settings changed
zone_updated|C|Zmieniono ustawienia strefy|Zone settings changed
zone_deleted|C|Usunięto strefę|Zone deleted
zone_deletion_failed|F|Nie udało się usunąć strefy|A zone could not be deleted
dns_source_create|C|Dodano listę blokowanych stron|List of blocked websites added
dns_source_update|C|Zmieniono listę blokowanych stron|List of blocked websites changed
dns_source_delete|C|Usunięto listę blokowanych stron|List of blocked websites removed
dns_blocklist_refreshed|A|Pobrano aktualną listę blokowanych stron|Fresh list of blocked websites downloaded
dns_blocklist_refresh_failed|F|Nie udało się pobrać listy blokowanych stron|The list of blocked websites could not be downloaded
dns_unbound_reloaded|A|Wczytano nowe ustawienia filtra stron|Website filter settings loaded
dns_apply_succeeded|A|Zastosowano ustawienia filtra stron|Website filter settings applied
dns_apply_failed|F|Nie udało się zastosować ustawień filtra stron|Website filter settings could not be applied
dns_apply_reload_failed|F|Nie udało się zastosować ustawień filtra stron|Website filter settings could not be applied
dns_domain_list_create|C|Dodano własną listę stron|Your own website list was added
dns_list_assignment_create|C|Włączono blokowanie stron z listy|Blocking of websites from a list turned on
dns_list_assignment_delete|C|Wyłączono blokowanie stron z listy|Blocking of websites from a list turned off
dns_zone_assignment_update|C|Zmieniono filtr stron w strefie|Zone website filter changed
dns_kids_preset_applied|C|Włączono filtr stron dla dzieci|Website filter for children turned on
dns_device_blacklist_appended|C|Zablokowano stronę na urządzeniu|A website was blocked on a device
dns_idn_homograph_observed|W|Ktoś otwierał adres podobny do znanej strony|Someone opened an address that imitates a known website
dns_passthrough_enabled|W|Filtr stron został pominięty|The website filter was bypassed
internet_access_rule_saved|C|Zmieniono zasadę dostępu do internetu|Internet access rule changed
internet_access_rule_deleted|C|Usunięto zasadę dostępu do internetu|Internet access rule removed
internet_access_profile_saved|C|Zapisano listę dozwolonych usług|List of allowed services saved
internet_access_profile_deleted|C|Usunięto listę dozwolonych usług|List of allowed services removed
ai_access_rule_saved|C|Zmieniono dostęp do usług AI|Access to AI services changed
ai_access_rule_deleted|C|Usunięto zasadę dostępu do usług AI|AI access rule removed
firewall_rule_added|C|Dodano regułę zapory|Firewall rule added
firewall_rule_removed|C|Usunięto regułę zapory|Firewall rule removed
firewall_reload_failed|W|Zapora nie wczytała nowych ustawień|The firewall did not load new settings
guardian_unlock_requested|W|Domownik prosi o odblokowanie strony|A household member asks to unblock a website
guardian_unlock_approved|C|Odblokowano stronę na prośbę domownika|A website was unblocked on request
guardian_unlock_extended|C|Przedłużono odblokowanie strony|Website unblocking was extended
guardian_unlock_revoked|C|Cofnięto odblokowanie strony|Website unblocking was withdrawn
guardian_unlock_denied|C|Odrzucono prośbę o odblokowanie|Unblock request declined
anomaly_detected|W|Urządzenie zachowuje się inaczej niż zwykle|A device behaves differently than usual
arp_anomaly_detected|W|Urządzenie może podszywać się pod inne|A device may be posing as another one
suspicious_arp_entry_blocked|B|Router odrzucił podejrzany adres w sieci|The router rejected a suspicious network address
suspicious_activity|W|Zauważono podejrzaną aktywność|Suspicious activity was noticed
security_threat_detected|W|Wykryto zagrożenie|A threat was detected
threat_enforcement|W|Router zareagował na zagrożenie|The router reacted to a threat
threat_enforcement_applied|W|Router zareagował na zagrożenie|The router reacted to a threat
threat_enforcement_confirmed|B|Router zablokował zagrożenie|The router blocked a threat
threat_enforcement_failed|W|Router nie zdołał zablokować zagrożenia|The router could not block a threat
threat_enforcement_partial_rollback|W|Router tylko częściowo zablokował zagrożenie|The router blocked a threat only in part
threat_enforcement_skipped|W|Router zauważył zagrożenie, ale go nie zablokował|The router noticed a threat but did not block it
threat_enforcement_skipped_no_corroboration|W|Router zauważył zagrożenie, ale go nie zablokował|The router noticed a threat but did not block it
threat_enforcement_no_target|W|Router zauważył zagrożenie, ale go nie zablokował|The router noticed a threat but did not block it
threat_enforcement_dryrun|W|Router zauważył zagrożenie, ale go nie zablokował|The router noticed a threat but did not block it
threat_enforcement_admin_skipped|W|Zagrożenie na urządzeniu administratora nie zostało zablokowane|A threat on the administrator's device was not blocked
threat_enforcement_admin_grace_skipped|W|Zagrożenie na urządzeniu administratora nie zostało zablokowane|A threat on the administrator's device was not blocked
ip_spoof|B|Zatrzymano urządzenie z samodzielnie wpisanym adresem|A device with a self-assigned address was stopped
ip_blocked|B|Zablokowano adres sieciowy|A network address was blocked
rate_limit_block|B|Zatrzymano zbyt częste próby|Too many attempts were stopped
replay_attack_blocked|B|Router zatrzymał próbę podszycia się|The router stopped an impersonation attempt
idor_attempt_blocked|B|Router zatrzymał próbę odczytu cudzych danych|The router stopped an attempt to read someone else's data
ips_config_updated|C|Zmieniono ustawienia automatycznego blokowania zagrożeń|Automatic threat blocking settings changed
anomaly_settings_updated|C|Zmieniono czułość wykrywania zagrożeń|Threat detection settings changed
ml_alert_feedback|C|Oceniono alert o nietypowym ruchu|An unusual traffic alert was rated
ml_model_stale|I|Router dawno nie uczył się zwykłego ruchu|The router has not relearned normal traffic for a while
fraud_call_started|W|Wykryto rozmowę, która może być oszustwem|A call that may be a scam was detected
fraud_alert_push_dispatched|A|Wysłano ostrzeżenie przed oszustwem|Scam warning sent
fraud_sni_tool_blocked|B|Zatrzymano zdalny pulpit w trakcie podejrzanej rozmowy|Remote control was stopped during a suspicious call
push_threat_undelivered|F|Ostrzeżenie o zagrożeniu nie dotarło na telefon|A threat warning did not reach the phone
service_restarted|A|Uruchomiono ponownie usługę routera|A router service was restarted
gadnet_restart_spawned|A|Uruchomiono ponownie panel routera|The router panel was restarted
system:restart_app:intent|C|Zlecono ponowne uruchomienie panelu|Panel restart requested
system:reboot:intent|C|Zlecono ponowne uruchomienie routera|Router restart requested
system:reboot:aborted|F|Router nie został uruchomiony ponownie|The router was not restarted
update_available|I|Jest nowa wersja oprogramowania routera|A new router version is available
update_applied|C|Zainstalowano aktualizację routera|Router update installed
update_apply_requested|C|Zlecono instalację aktualizacji|Update installation requested
update_apply_scheduled|C|Zaplanowano instalację aktualizacji|Update installation scheduled
update_schedule_cancelled|C|Odwołano zaplanowaną aktualizację|Scheduled update cancelled
update_rollback_requested|C|Zlecono powrót do poprzedniej wersji|Return to the previous version requested
update_check_completed|A|Sprawdzono, czy jest aktualizacja|Checked for an update
update_check_failed|F|Nie udało się sprawdzić aktualizacji|Checking for an update failed
update_commit_failed|W|Aktualizacja nie została trwale zapisana|The update was not saved permanently
update_manifest_refused|W|Odrzucono aktualizację, której nie dało się potwierdzić|An update that could not be verified was refused
config_reset_defaults|C|Przywrócono ustawienia domyślne|Settings reset to defaults
settings_saved|C|Zapisano ustawienia routera|Router settings saved
manual_backup_requested|C|Zlecono zrobienie kopii zapasowej|Backup requested
backup_destination_configured|C|Ustawiono miejsce na kopie zapasowe|Backup location set
backup_offsite_not_configured|W|Brak kopii zapasowej poza routerem|No backup outside the router
backup_keys_not_escrowed|W|Klucze do kopii zapasowej nie są zapisane poza routerem|Backup keys are not stored outside the router
backup_keys_escrowed|C|Zapisano klucze do kopii zapasowej|Backup keys stored
certificate_revoked|C|Unieważniono certyfikat|Certificate cancelled
certificate_installation_verified|I|Potwierdzono certyfikat urządzenia|Device certificate confirmed
device_certificate_issued|C|Wydano certyfikat dla urządzenia|Certificate issued for a device
member_certificate_issued|C|Wydano certyfikat domownikowi|Certificate issued to a household member
admin_certificate_generated|C|Utworzono certyfikat administratora|Administrator certificate created
local_cert_auto_renewed|A|Router odnowił swój certyfikat|The router renewed its certificate
local_cert_auto_renew_failed|W|Router nie odnowił swojego certyfikatu|The router could not renew its certificate
finalize_setup_initiated|C|Zakończono konfigurację routera|Router setup finished
setup_pin_validated|I|Podano poprawny PIN konfiguracji|Correct setup PIN entered
setup_pin_validation_failed|W|Podano zły PIN konfiguracji|Wrong setup PIN entered
member_enrol_link_issued|C|Utworzono link zapraszający domownika|Invitation link for a household member created
member_enrolment_failed|F|Domownik nie dokończył dołączania|A household member did not finish joining
browser_paired|C|Połączono przeglądarkę GADNET z domem|GADNET Browser connected to the home
browser_pair_approved|C|Zgodzono się na połączenie przeglądarki GADNET|GADNET Browser connection approved
browser_unpaired|C|Odłączono przeglądarkę GADNET|GADNET Browser disconnected
browser_vault_unlocked|S|Otwarto zapisane hasła w przeglądarce GADNET|Saved passwords opened in GADNET Browser
browser_vault_unlock_refused|W|Odmówiono otwarcia zapisanych haseł|Opening saved passwords was refused
browser_silent|I|Przeglądarka GADNET od dawna się nie odzywa|GADNET Browser has not been in touch for a while
call_protection_silent|W|Ochrona rozmów na telefonie przestała się zgłaszać|Call protection on a phone stopped reporting
network_loop_detected|W|Kabel tworzy pętlę w sieci|A cable makes a loop in the network
network_loop_blocked|B|Router odciął pętlę zrobioną kablem|The router cut off a cable loop
network_loop_released|A|Pętla w sieci zniknęła|The network loop is gone
network_port_role_changed|C|Zmieniono przeznaczenie gniazda sieciowego|A network socket got a new purpose
network_port_restarted|C|Uruchomiono ponownie gniazdo sieciowe|A network socket was restarted
network_port_auto_attached|A|Router włączył do sieci nowe gniazdo|The router added a new network socket
network_wan_config_changed|C|Zmieniono ustawienia internetu od operatora|Provider internet settings changed
network_wan_failover_changed|C|Zmieniono ustawienia zapasowego internetu|Backup internet settings changed
network_wan_backup_changed|C|Zmieniono zapasowe łącze internetowe|Backup internet connection changed
ddns_saved|C|Zmieniono stały adres domu w internecie|The home's internet address name was changed
wireguard_policy_saved|C|Zmieniono zasady połączenia VPN|VPN rules changed
switch_added|C|Dodano przełącznik sieciowy|Network switch added
switch_removed|C|Usunięto przełącznik sieciowy|Network switch removed
cameras:preview_opened|I|Ktoś otworzył podgląd kamery|Someone opened a camera preview
cameras:preview_closed|I|Zamknięto podgląd kamery|A camera preview was closed
cameras:credential_stored|C|Zapisano hasło do kamery|Camera password saved
cameras:credential_deleted|C|Usunięto hasło do kamery|Camera password removed
cameras:discovery_sweep|A|Router poszukał kamer w domu|The router looked for cameras at home
printing:job_received|I|Wysłano dokument do drukarki|A document was sent to the printer
printing:job_failed|F|Dokument nie został wydrukowany|A document was not printed
printing:job_cancelled|C|Anulowano drukowanie|Printing cancelled
printing:quota_exceeded|B|Osiągnięto limit drukowania|Printing limit reached
assistant_action|C|Asystent wykonał polecenie|The assistant carried out a command
assistant_refused|I|Asystent odmówił wykonania polecenia|The assistant refused a command
assistant_cancelled|I|Anulowano polecenie dla asystenta|A command for the assistant was cancelled
assistant_read|I|Asystent odczytał dane routera|The assistant read router data
dsar_export|C|Pobrano kopię danych osobowych|A copy of personal data was exported
dsar_erase|C|Usunięto dane osobowe|Personal data was erased
nmap_scan_completed|C|Sprawdzono, jakie usługi działają na urządzeniu|A device's open services were checked
security.traffic_destinations_viewed|I|Ktoś przeglądał, dokąd łączą się urządzenia|Someone viewed where devices connect
security.traffic_flows_viewed|I|Ktoś przeglądał połączenia urządzenia|Someone viewed a device's connections
security.sni_observations_viewed|I|Ktoś przeglądał nazwy odwiedzanych stron|Someone viewed the names of visited websites
network.sni_observed|I|Zauważono połączenie ze stroną|A connection to a website was noticed`;

    const EVENTS = new Map(LINES.trim().split('\n').map(line => {
        const [code, kind, pl, en] = line.split('|');
        return [code, { kind, title: [pl, en] }];
    }));

    const MEANING = {
        S: ['Jeśli to nie Ty ani nikt z domowników, zakończ tę sesję w „Aktywnych sesjach”.', 'If this was not you or anyone at home, end the session in “Active sessions”.'],
        C: ['Jeśli to nie Twoja zmiana, sprawdź szczegóły.', 'If this was not your change, check the details.'],
        B: ['Router już to zatrzymał. Zajrzyj w szczegóły, jeśli powtarza się często.', 'The router already stopped it. Check the details if it keeps happening.'],
        W: ['Warto sprawdzić, czego to dotyczy. Otwórz szczegóły.', 'Worth checking what this is about. Open the details.'],
        F: ['Coś się nie udało. Spróbuj ponownie, a jeśli to wraca, otwórz szczegóły.', 'Something did not work. Try again, and open the details if it comes back.'],
        A: ['Router zrobił to sam. Nie musisz nic robić.', 'The router did this by itself. Nothing to do.'],
        I: ['To tylko informacja.', 'For your information only.'],
    };
    const OWN_MEANING = {
        auth_failure: ['Pojedyncza pomyłka jest normalna. Wiele prób z rzędu może oznaczać, że ktoś zgaduje dostęp.', 'A single mistake is normal. Many in a row may mean someone is guessing.'],
        ssh_login: ['To dostęp dla technika. Jeśli nikt taki teraz nie pracuje przy routerze, wyłącz go w ustawieniach.', 'This is access for a technician. If nobody is working on the router now, turn it off in settings.'],
        wifi_password_retrieved: ['Ktoś z dostępem do panelu zobaczył hasło do Wi-Fi. Jeśli to nie Ty, zmień je.', 'Someone with panel access saw the Wi-Fi password. If it was not you, change it.'],
        anomaly_detected: ['To nie musi być atak. Tak wygląda też duża kopia zdjęć albo nowa aplikacja.', 'It need not be an attack. A large photo backup or a new app looks the same.'],
        device_auto_isolated: ['Urządzenie nie ma teraz dostępu do sieci. Sprawdź je, zanim przywrócisz dostęp.', 'The device has no network access now. Check it before you restore it.'],
        ip_spoof: ['Ktoś ręcznie wpisał adres w ustawieniach urządzenia. Ustaw w nim automatyczne pobieranie adresu.', 'Someone typed an address into the device settings. Set the device to get its address automatically.'],
        guardian_unlock_requested: ['Prośba mogła już zostać rozpatrzona. Sprawdź w powiadomieniach u góry.', 'The request may already be settled. Check the notifications at the top.'],
        backup_offsite_not_configured: ['Gdy zepsuje się karta pamięci routera, ustawień nie będzie skąd odtworzyć.', 'If the router’s memory card fails, there is nothing to restore the settings from.'],
        device_auto_isolation_failed: ['Urządzenie nadal może działać w sieci. Zablokuj je ręcznie i otwórz szczegóły.', 'The device may still be on the network. Block it yourself and open the details.'],
        threat_enforcement_failed: ['Zagrożenie może nadal działać. Otwórz szczegóły i zablokuj urządzenie ręcznie.', 'The threat may still be active. Open the details and block the device yourself.'],
        update_available: ['Zainstalujesz ją w ustawieniach routera.', 'You can install it in the router settings.'],
        network_loop_detected: ['Ten sam kabel wraca do routera lub przełącznika. Odłącz jeden jego koniec.', 'The same cable leads back to the router or switch. Unplug one end.'],
        device_identity_transition: ['Telefony często same zmieniają adres. Nie musisz nic robić.', 'Phones often change their address on their own. Nothing to do.'],
    };

    const TOPICS = [
        [/csrf|ssrf|idor|spoof|brute|replay|violation|attack|blacklisted|access_denied|debug_mode|rate_limit|body_size|url_rejected|scan_target|loop_attempt|fingerprint_collision|isolation_override/, 'Nietypowa próba dostępu', 'Unusual access attempt', 'W'],
        [/^(threat|ips|anomaly|ml_|tls_fingerprint|runtime_security|dnsmasq_unsupervised)/, 'Wykrywanie zagrożeń', 'Threat detection'],
        [/^(fraud|call_)/, 'Ochrona przed oszustwami', 'Scam protection'],
        [/^cameras|camera/, 'Kamery', 'Cameras'],
        [/^printing/, 'Drukarka', 'Printer'],
        [/^smart_home/, 'Urządzenia smart home', 'Smart home devices'],
        [/^(voice|assistant)|^action_unavailable/, 'Asystent', 'Assistant'],
        [/^(update|system_update)/, 'Aktualizacja routera', 'Router update'],
        [/backup|restored|escrow/, 'Kopia zapasowa', 'Backup'],
        [/^browser|^browser_only|posture/, 'Przeglądarka GADNET', 'GADNET Browser'],
        [/^(federation|fleet|router_|peer_|passport|offer|membership|partner|resource|grant|revocations|identity_|server_staged|transport)/, 'Połączenie z innym domem', 'Connection with another home'],
        [/wifi|wlan/, 'Sieć Wi-Fi', 'Wi-Fi network'],
        [/^(dns|dnssec|creator_lists|feed)|local_dns/, 'Filtr stron', 'Website filter'],
        [/^(wireguard|vpn)/, 'Połączenie VPN', 'VPN connection'],
        [/^(firewall|port_segment)/, 'Zapora', 'Firewall'],
        [/^(network|switch|topology|lan_|routing|vlan|ddns|mdns)/, 'Ustawienia sieci', 'Network settings'],
        [/zone/, 'Strefy', 'Zones'],
        [/passkey|webauthn|credential|2fa|two_factor|recovery|seed_|challenge/, 'Sposób logowania', 'Sign-in method'],
        [/cert|crl|csr|^ca_|^est_|mtls|^key_|openssl|escrow/, 'Certyfikat', 'Certificate'],
        [/^(session|token|emergency|failed_|account|auth|invalid_token|login|pre_admin|admission)/, 'Logowanie', 'Sign-in'],
        [/^(admin_push|webpush|push|notification|webhook|admin_custom)/, 'Powiadomienia', 'Notifications'],
        [/^(setup|finalize|first_boot|admin_flag|admin_boot|admin_reg|admin_auth|onboarding)/, 'Konfiguracja routera', 'Router setup'],
        [/^(dsar|privacy|history|cross_border)/, 'Dane osobowe', 'Personal data'],
        [/^(internet_access|connection_rule|guardian|policy|session_policy)/, 'Zasady dostępu', 'Access rules'],
        [/dhcp|device|isolation|admin_ip|admin_mac/, 'Urządzenie w sieci', 'Device on the network'],
        [/^(user|member)/, 'Konto domownika', 'Household account'],
    ];
    const OUTCOMES = [
        [/(?:^|[_:.])(?:fail|error|denied|refused|rejected|invalid|incomplete|malformed|missing|degraded|conflict|exceeded|exhausted|mismatch|unverifiable|untrusted)/, 'coś się nie udało', 'something did not work', 'F'],
        [/(?:^|[_:.])(?:deleted|removed|revoked|cleared|cancelled|disabled|wiped|voided|stopped|ended|dismissed)/, 'usunięto lub wyłączono', 'removed or turned off', 'C'],
        [/(?:^|[_:.])(?:created|added|issued|enabled|registered|stored|generated|paired|imported|signed)/, 'dodano lub włączono', 'added or turned on', 'C'],
        [/(?:^|[_:.])(?:updated|changed|saved|set$|applied|configured|toggled|reset|rotated|renewed|regenerated|update$|change$|completed|succeeded)/, 'zapisano zmianę', 'a change was saved', 'C'],
    ];

    const CODE = /^[a-z0-9]+([_:.-][a-z0-9]+)+$/i;

    const ROUTINE = /^(perf:|metric$|tls_handshake|token_refresh_success|dns_(unbound_reloaded|ech_observed|forced_|doh_bypass|rpz_|conditional_reconciled|trust_anchor)|captive_dns|firewall_(initialized|persisted_replay|netmap_replay|reloaded)|webpush_egress|vapid_|pqc?_|zone_creation_|setup_ap_|security\.|[a-z_]+:(reapply|firewall_pinhole|chain_|reflector_config))/i;

    function enforcementCode(actions) {
        const ok = step => typeof step === 'string' && step !== '' && !/^(error|disabled)/.test(step);
        if (!actions || typeof actions !== 'object') return 'threat_enforcement_applied';
        return ok(actions.move_to_isolation) && ok(actions.drop_rule) && !actions.rollback
            ? 'threat_enforcement_confirmed'
            : 'threat_enforcement_failed';
    }

    function describe(raw, details = null) {
        let code = String(raw || '').trim().toLowerCase();
        if (code === 'threat_enforcement_applied') code = enforcementCode(details?.actions);
        const own = EVENTS.get(code);
        if (own) return { ...own, meaning: OWN_MEANING[code] || MEANING[own.kind], known: true };
        if (!CODE.test(code)) return null;
        const topic = TOPICS.find(([re]) => re.test(code)) || [null, 'Praca routera', 'Router operation'];
        const outcome = OUTCOMES.find(([re]) => re.test(code));
        const kind = topic[3] || outcome?.[3] || 'I';
        const title = topic[3]
            ? [topic[1], topic[2]]
            : [`${topic[1]}: ${outcome ? outcome[1] : 'nowe zdarzenie'}`, `${topic[2]}: ${outcome ? outcome[2] : 'new event'}`];
        return { title, meaning: MEANING[kind], kind, known: false };
    }

    function logUrl(code, from, to = from) {
        const params = new URLSearchParams();
        if (code) params.set('event', code);
        const start = new Date(from);
        const end = new Date(to);
        if (from && Number.isFinite(start.getTime()) && Number.isFinite(end.getTime())) {
            params.set('from', start.toISOString());
            params.set('to', end.toISOString());
        }
        const query = params.toString();
        return `/admin/audit-logs${query ? `?${query}` : ''}`;
    }

    window.GadnetHubEvents = { describe, logUrl, isRoutine: code => ROUTINE.test(String(code || '')) };
})();
