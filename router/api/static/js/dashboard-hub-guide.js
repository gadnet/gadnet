(() => {
    'use strict';

    const SETTINGS = '/admin/settings';

    const HOME_TOPICS = [
        {
            id: 'wifi-change', title: ['Zmiana nazwy lub hasła Wi-Fi', 'Change the Wi-Fi name or password'],
            answer: ['W ustawieniach Wi-Fi wpisz nową nazwę lub hasło i zapisz. Potem połącz wszystkie urządzenia ponownie.',
                'In the Wi-Fi settings enter the new name or password and save. Then reconnect every device.'],
            actions: [{ label: ['Otwórz ustawienia Wi-Fi', 'Open Wi-Fi settings'], go: { wizard: 'wifi-settings' } }],
            say: ['odlaczyc sasiad wifi', 'sasiad wifi', 'sasiad korzysta wifi', 'ktos kradnie wifi', 'zmien hasl wifi', 'zmian hasl wifi', 'zmien nazw wifi', 'zmian nazw wifi', 'ustaw hasl wifi', 'ustawieni wifi', 'change wifi password', 'change wifi name', 'wifi settings'],
        },
        {
            id: 'wifi-show', title: ['Hasło i kod QR Wi-Fi', 'Wi-Fi password and QR code'],
            answer: ['Kod QR i hasło są w temacie Wi-Fi. Wystarczy pokazać kod telefonowi, żeby się połączył.',
                'The QR code and password are in the Wi-Fi topic. Show the code to a phone and it connects.'],
            actions: [{ label: ['Pokaż kod QR i hasło', 'Show the QR code and password'], go: { goal: 'wifi' } }],
            say: ['hasl wifi', 'kod qr', 'polaczyc wifi', 'podlaczyc wifi', 'wifi password', 'qr code', 'connect wifi', 'zapomnial hasl wifi', 'forgot wifi password'],
        },
        {
            id: 'wifi-guest', title: ['Gość w Wi-Fi', 'A guest on Wi-Fi'],
            answer: ['Pokaż gościowi kod QR. Gdy jego urządzenie pojawi się w sprawach do decyzji, wybierz „Do Gości”. Będzie mieć internet, ale nie zobaczy Twoich urządzeń.',
                'Show your guest the QR code. When their device appears in the items to review, choose “To Guests”. They get internet but cannot see your devices.'],
            actions: [{ label: ['Pokaż kod QR', 'Show the QR code'], go: { goal: 'wifi' } }, { label: ['Sprawy do decyzji', 'Items to review'], go: { goal: 'decisions' } }],
            say: ['gosciom hasl', 'wlaczyc wifi gosc', 'wlacz wifi gosc', 'wpuscic gosc internet', 'wpuscic gosc', 'podlaczyc gosc wifi', 'gosci wifi', 'gosc wifi', 'podlaczyc gosc', 'siec gosci', 'guest wifi', 'guest network'],
        },
        {
            id: 'wifi-weak', title: ['Słaby zasięg Wi-Fi', 'Weak Wi-Fi signal'],
            answer: ['Postaw router wysoko, na środku domu i z dala od metalu. W temacie Wi-Fi zobaczysz, które urządzenia mają słaby sygnał.',
                'Place the router high, in the middle of the home and away from metal. The Wi-Fi topic shows which devices have a weak signal.'],
            actions: [{ label: ['Pokaż urządzenia w Wi-Fi', 'Show devices on Wi-Fi'], go: { goal: 'wifi' } }],
            say: ['nie ma zasieg', 'brak zasieg', 'no signal', 'zasieg wifi', 'slab zasieg', 'slab wifi', 'slab sygnal', 'woln wifi', 'weak signal', 'weak wifi', 'slow wifi'],
        },
        {
            id: 'internet-down', title: ['Nie działa internet', 'The internet is not working'],
            answer: ['Sprawdzę kabel, dostawcę i połączenie, a potem powiem, co zrobić.',
                'I will check the cable, the provider and the connection, then say what to do.'],
            actions: [{ label: ['Sprawdź internet', 'Check the internet'], go: { diagnose: 'internet' } }],
            say: ['internet co przerywa', 'nie ma internet', 'nie dzial internet', 'brak internet', 'czy dzial internet', 'sprawdz internet', 'sprawdz polaczeni', 'internet not working', 'no internet', 'internet down', 'is internet working', 'nie dzial net', 'nie mam net', 'nie ma net', 'nie mam neta', 'nie ma neta', 'internet rwie', 'internet przerywa', 'internet zrywa', 'net rwie', 'gry online nie dzial', 'internet drops', 'internet keeps dropping'],
        },
        {
            id: 'internet-slow', title: ['Wolny internet', 'Slow internet'],
            answer: ['Sprawdź, kto pobiera najwięcej i czy problem jest tylko w Wi-Fi. Prędkości łącza tu nie mierzę.',
                'Check who uses the most data and whether only Wi-Fi is affected. I do not measure the line speed here.'],
            actions: [{ label: ['Kto pobiera najwięcej', 'Who uses the most'], go: { quick: 'usage' } }, { label: ['Sprawdź internet', 'Check the internet'], go: { diagnose: 'internet' } }],
            say: ['zacina', 'film zacina', 'buforuj', 'buffering', 'woln internet dzial', 'woln internet', 'predkosc internet', 'szybkosc internet', 'test predkosc', 'slow internet', 'speed test', 'internet speed', 'woln net', 'internet muli'],
        },
        {
            id: 'site-broken', title: ['Nie działa jedna strona', 'One website does not work'],
            answer: ['Wpisz adres strony i wybierz urządzenie. Powiem, czy coś ją blokuje.',
                'Enter the website and choose the device. I will say whether something blocks it.'],
            actions: [{ label: ['Sprawdź stronę', 'Check the website'], go: { diagnose: 'site' } }],
            say: ['kto zablok stron', 'dlaczego zablok stron', 'czemu zablok stron', 'co zablok stron', 'nie moze wejsc stron', 'nie moge wejsc stron', 'nie dzial stron', 'nie otwier stron', 'dlaczego stron', 'nie laduj stron', 'website not work', 'site not work', 'site not open', 'why blocked', 'why site blocked', 'who blocked'],
        },
        {
            id: 'block-site', title: ['Blokada strony', 'Block a website'],
            answer: ['Wpisz adres strony i wybierz, kogo ma dotyczyć: osobę, urządzenie, strefę albo cały dom.',
                'Enter the website and choose who it applies to: a person, a device, a zone or the whole home.'],
            actions: [{ label: ['Zablokuj stronę', 'Block a website'], go: { wizard: 'block-site' } }],
            say: ['zablok stron', 'blokad stron', 'block website', 'block site', 'block page'],
        },
        {
            id: 'unblock-site', title: ['Odblokowanie strony', 'Unblock a website'],
            answer: ['Sprawdź stronę, a pokażę, co ją blokuje, i przycisk, który zdejmie blokadę.',
                'Check the website. I will show what blocks it and a button that removes the block.'],
            actions: [{ label: ['Sprawdź stronę', 'Check the website'], go: { diagnose: 'site' } }, { label: ['Lista zasad', 'List of rules'], go: { view: 'rules' } }],
            say: ['dodac wyjatek stron', 'dodaj wyjatek stron', 'wyjatek stron', 'dozwol stron', 'wylacz blokad stron', 'usun blokad stron', 'zdejmij blokad', 'odblok stron', 'odblok', 'unblock website', 'unblock', 'allow website', 'allow site', 'add exception', 'whitelist'],
        },
        {
            id: 'ads', title: ['Blokowanie reklam', 'Block ads'],
            answer: ['W Zasadach wybierz, dla kogo: cały dom, osoba albo jedno urządzenie. Potem włącz „Reklamy i trackery”. Reklam wewnątrz filmów, np. na YouTube, filtr nie usunie.',
                'In Rules choose who it is for: the whole home, a person or one device. Then turn on “Ads & trackers”. It cannot remove ads inside videos, e.g. on YouTube.'],
            actions: [{ label: ['Otwórz Zasady', 'Open Rules'], go: { view: 'rules' } }],
            say: ['blokad reklam', 'wylacz reklam', 'zablok reklam', 'blokow reklam', 'reklam', 'block ads', 'ads', 'trackers'],
        },
        {
            id: 'adult', title: ['Strony dla dorosłych', 'Adult websites'],
            answer: ['W Zasadach włącz „Treści dla dorosłych (18+)”.', 'In Rules turn on “Adult content (18+)”.'],
            actions: [{ label: ['Otwórz Zasady', 'Open Rules'], go: { view: 'rules' } }],
            say: ['dzieck pornografi', 'nie widzial pornografi', 'zablok stron dorosl', 'dorosl', 'pornografi', 'block adult website', 'adult website', 'adult content', 'zablok porno', 'porno', 'block porn', 'porn'],
        },
        {
            id: 'malware', title: ['Ochrona przed wirusami', 'Malware protection'],
            answer: ['W Zasadach włącz ochronę przed wirusami i phishingiem. Zatrzymuje znane niebezpieczne strony, ale nie zastępuje programu antywirusowego.',
                'In Rules turn on malware and phishing protection. It stops known dangerous sites but does not replace antivirus software.'],
            actions: [{ label: ['Otwórz Zasady', 'Open Rules'], go: { view: 'rules' } }],
            say: ['router antywirus', 'antywirus', 'dziwn link', 'oszustw', 'chroni oszust', 'sms doplat', 'doplat paczk', 'podejrzan sms', 'podejrzan link', 'ochron wirus', 'wirus', 'phishing', 'oszust', 'malware protection', 'malware', 'virus', 'scam', 'antivirus', 'suspicious link'],
        },
        {
            id: 'banking', title: ['Tarcza bankowości', 'Banking shield'],
            answer: ['Gdy ktoś otworzy stronę banku, tarcza blokuje zdalne sterowanie, np. AnyDesk, tylko na urządzeniach tej osoby. W Zasadach wybierzesz, kogo chroni.',
                'When someone opens their bank, the shield blocks remote control such as AnyDesk on that person’s devices only. In Rules you choose who it protects.'],
            actions: [{ label: ['Otwórz Zasady', 'Open Rules'], go: { view: 'rules' } }],
            say: ['tarcz bank', 'ochron bank', 'banking shield', 'banking protection'],
        },
        {
            id: 'parental', title: ['Kontrola rodzicielska', 'Parental controls'],
            answer: ['Dodaj dziecko jako domownika i przypisz mu jego urządzenia. Potem ustawisz ciszę nocną, tryb nauki i blokady stron tylko dla tej osoby.',
                'Add the child as a household member and assign their devices. Then set a bedtime, study mode and website blocks for that person only.'],
            actions: [{ label: ['Domownicy i urządzenia', 'People and devices'], go: { goal: 'people' } }, { label: ['Ogranicz internet', 'Limit the internet'], go: { goal: 'control' } }],
            say: ['kontrol rodzic', 'ochron dziec', 'parental control', 'protect child', 'protect kids', 'ogranicz dzieck telefon'],
        },
        {
            id: 'bedtime', title: ['Internet wyłączony na noc', 'No internet at night'],
            answer: ['Cisza nocna wyłącza internet wybranej osobie o stałych godzinach.',
                'Bedtime turns the internet off for a chosen person at set hours.'],
            actions: [{ label: ['Ustaw ciszę nocną', 'Set a bedtime'], go: { wizard: 'policy-recipe', recipeId: 'night_quiet' } }, { label: ['Zmień lub wyłącz w Zasadach', 'Change or turn off in Rules'], go: { view: 'rules' } }],
            say: ['harmonogram internet', 'internet schedule', 'ustaw godzin internet', 'godzin internet', 'turn off internet night', 'internet off at night', 'cisz nocn', 'wylacz internet dziec noc', 'wylacz internet noc', 'internet noc', 'bedtime', 'internet night'],
        },
        {
            id: 'study', title: ['Tryb nauki', 'Study mode'],
            answer: ['Tryb nauki zostawia tylko strony z listy do nauki. Listę zobaczysz i zmienisz, gdy otworzysz tryb. Wybierasz, kogo dotyczy. Działa od razu, aż go wyłączysz w Zasadach.',
                'Study mode leaves only the websites on the learning list. Open the mode to see and change the list. You choose who it applies to. It works at once, until you turn it off in Rules.'],
            actions: [{ label: ['Ustaw tryb nauki', 'Set study mode'], go: { wizard: 'policy-recipe', recipeId: 'study_mode' } }, { label: ['Zmień lub wyłącz w Zasadach', 'Change or turn off in Rules'], go: { view: 'rules' } }],
            say: ['stron oprocz szkol', 'tylko stron szkol', 'tryb nauk', 'czas nauk', 'study mode', 'homework'],
        },
        {
            id: 'limit', title: ['Wstrzymanie lub ograniczenie internetu', 'Pause or limit the internet'],
            answer: ['Internet wstrzymasz od razu dla osoby albo całego domu. Stałe godziny ustawisz jako ciszę nocną.',
                'Pause the internet at once for a person or the whole home. For fixed hours set a bedtime.'],
            actions: [{ label: ['Wstrzymaj internet', 'Pause the internet'], go: { wizard: 'quick-pause' } }, { label: ['Stałe godziny', 'Fixed hours'], go: { wizard: 'policy-recipe', recipeId: 'night_quiet' } }],
            say: ['pauz dziec', 'pauz internet', 'przerw obiad', 'harmonogram', 'przerw internet godzin', 'zatrzymac internet obiad', 'zatrzymac internet', 'zatrzymaj internet', 'ogranicz czas dziec', 'ogranicz czas', 'ogranicz internet', 'limit czas', 'wylacz internet dziec', 'wylacz internet', 'wstrzym internet', 'przerw rodzin', 'pause internet', 'limit internet', 'screen time', 'turn off internet', 'family break', 'dinner break'],
        },
        {
            id: 'add-device', title: ['Nowe urządzenie', 'A new device'],
            answer: ['Połącz je z Wi-Fi albo kablem. Pojawi się w sprawach do decyzji i tam je zatwierdzisz.',
                'Connect it to Wi-Fi or by cable. It appears in the items to review, where you approve it.'],
            actions: [{ label: ['Sprawy do decyzji', 'Items to review'], go: { goal: 'decisions' } }, { label: ['Dodaj urządzenie', 'Add a device'], go: { wizard: 'add-device' } }],
            say: ['wpusc now urzadzeni', 'wpusc urzadzeni', 'dodac now urzadzeni', 'dodac urzadzeni', 'dodaj urzadzeni', 'now urzadzeni', 'zatwierdz urzadzeni', 'podlaczyc urzadzeni', 'add device', 'new device', 'approve device', 'allow new device'],
        },
        {
            id: 'block-device', title: ['Blokada urządzenia', 'Block a device'],
            answer: ['Otwórz urządzenie na liście i wybierz blokadę. Zdejmiesz ją w tym samym miejscu.',
                'Open the device in the list and choose block. You undo it in the same place.'],
            actions: [{ label: ['Lista urządzeń', 'List of devices'], go: { goal: 'people' } }],
            say: ['usunac telefon list', 'usunac star telefon list', 'zablok urzadzeni', 'odlaczyc urzadzeni', 'wyrzucic urzadzeni', 'block device', 'remove device', 'usun urzadzeni', 'usunac urzadzeni', 'delete device'],
        },
        {
            id: 'rename-device', title: ['Nazwa lub właściciel urządzenia', 'Device name or owner'],
            answer: ['Otwórz „Szczegóły” urządzenia na liście. Tam zmienisz nazwę i właściciela.',
                'Open the device’s Details in the list. Change its name and owner there.'],
            actions: [{ label: ['Lista urządzeń', 'List of devices'], go: { goal: 'people' } }],
            say: ['zmienic nazw telefon', 'nazw telefon liscie', 'zmien nazw urzadzeni', 'nazw urzadzeni', 'wlascicie urzadzeni', 'przypisac urzadzeni', 'przypisz urzadzeni', 'rename device', 'device name', 'device owner', 'assign device'],
        },
        {
            id: 'unknown-device', title: ['Nieznane urządzenie', 'An unknown device'],
            answer: ['Nowe urządzenia czekają w sprawach do decyzji. Jeśli któregoś nie znasz, zablokuj je.',
                'New devices wait in the items to review. If you do not recognise one, block it.'],
            actions: [{ label: ['Sprawy do decyzji', 'Items to review'], go: { goal: 'decisions' } }, { label: ['Lista urządzeń', 'List of devices'], go: { goal: 'people' } }],
            say: ['ktos obcy', 'obcy sieci', 'obcy wifi', 'nieznan urzadzeni', 'obc urzadzeni', 'unknown device', 'strange device'],
        },
        {
            id: 'add-person', title: ['Nowy domownik', 'A new household member'],
            answer: ['Dodaj osobę, a potem w jej profilu przypisz urządzenia i pokaż kod do logowania.',
                'Add the person, then in their profile assign devices and show the sign-in code.'],
            actions: [{ label: ['Dodaj domownika', 'Add a person'], go: { wizard: 'add-person' } }],
            say: ['dodaj zone', 'dodac zone', 'dodaj meza', 'dodac meza', 'dodaj babci', 'dodac domownik', 'dodaj domownik', 'now domownik', 'dodac dzieck', 'dodaj dzieck', 'dodac osob', 'dodaj osob', 'add person', 'add child', 'add household', 'add member'],
        },
        { id: 'online', title: ['Kto jest teraz w sieci', 'Who is online now'], quick: 'online', say: ['kto korzysta wifi', 'kto uzywa wifi', 'kto podlaczon wifi', 'kto sieci', 'urzadzeni sieci', 'kto online', 'who online', 'who connected', 'devices online', 'kto korzysta internet', 'kto podlaczon', 'who uses wifi'] },
        { id: 'safe', title: ['Czy w domu jest bezpiecznie', 'Is my home safe'], quick: 'safe', say: ['siec bezpieczn', 'domu bezpieczn', 'bezpieczn', 'ktos wlama', 'wlama', 'zhakowa', 'network safe', 'home safe', 'hacked'] },
        { id: 'blocked', title: ['Co zostało zablokowane', 'What was blocked'], quick: 'blocked', say: ['zablokowales', 'ile zablokowa', 'co zablokowan', 'did block', 'what blocked'] },
        { id: 'usage', title: ['Kto pobiera najwięcej', 'Who uses the most data'], quick: 'usage', say: ['kto zuzywa najwiecej internet', 'zuzywa najwiecej', 'pobier najwiecej', 'najwiecej danych', 'zuzyci danych', 'most data', 'data usage', 'ile danych'] },
        {
            id: 'updates', title: ['Aktualizacje routera', 'Router updates'],
            answer: ['W Ustawieniach sprawdzisz i zainstalujesz aktualizację. Podczas instalacji internet może zniknąć na kilka minut. Jeśli po aktualizacji coś nie działa, na tej samej stronie możesz ją cofnąć.',
                'Check for and install an update in Settings. The internet may stop for a few minutes during installation. If something fails after an update, you can roll it back on the same page.'],
            actions: [{ label: ['Sprawdź aktualizacje', 'Check for updates'], go: { href: `${SETTINGS}#updates-check-btn` } }, { label: ['Aktualizacje automatyczne', 'Automatic updates'], go: { href: `${SETTINGS}#settings-section-updates` } }],
            say: ['router aktualizuj', 'cofnac aktualizac', 'wlaczyc automatyczn aktualizacj', 'aktualizacj', 'zaktualiz router', 'zaktualiz', 'now wersj', 'update router', 'updates', 'upgrade router', 'new version', 'router aktualn', 'najnowsz wersj'],
        },
        {
            id: 'restart', title: ['Ponowne uruchomienie routera', 'Restart the router'],
            answer: ['Zrobisz to w Ustawieniach i tam potwierdzisz. Internet zniknie na kilka minut.',
                'Do it in Settings and confirm there. The internet stops for a few minutes.'],
            actions: [{ label: ['Otwórz zasilanie routera', 'Open router power'], go: { href: `${SETTINGS}#system-power-reboot` } }],
            say: ['ponownie uruchomic gadnet', 'ponownie uruchomic urzadzeni gadnet', 'router nie odpowiada', 'router zawiesil', 'uruchom ponownie router', 'uruchomic ponownie router', 'zrestart router', 'restart router', 'reboot router', 'zrestart', 'restart', 'reboot'],
        },
        {
            id: 'power-off', title: ['Wyłączenie routera', 'Turn the router off'],
            answer: ['Zrobisz to w Ustawieniach. Potem włączysz router tylko ręcznie, przy urządzeniu.',
                'Do it in Settings. Afterwards you can only turn the router on by hand, at the device.'],
            actions: [{ label: ['Otwórz zasilanie routera', 'Open router power'], go: { href: `${SETTINGS}#system-power-shutdown` } }],
            say: ['wylacz router', 'turn off router', 'shut down router'],
        },
        {
            id: 'backup', title: ['Kopia zapasowa', 'Backup'],
            answer: ['W Ustawieniach zrobisz kopię i sprawdzisz, czy ostatnia się udała.',
                'Make a backup in Settings and check whether the last one succeeded.'],
            actions: [{ label: ['Otwórz kopie zapasowe', 'Open backups'], go: { href: `${SETTINGS}#settings-maintenance` } }],
            say: ['zapisac ustawieni router', 'wymienic router', 'nowy router', 'zrob kopi zapasow', 'kopi zapasow', 'make backup', 'backup', 'zrobic kopi', 'restore backup'],
        },
        {
            id: 'factory-reset', title: ['Ustawienia fabryczne', 'Factory settings'],
            answer: ['W panelu nie ma takiego przycisku, żeby nikt przypadkiem nie skasował ustawień domu. Jeśli coś nie działa, najpierw uruchom router ponownie.',
                'The panel has no such button, so nobody erases the home’s settings by accident. If something is wrong, restart the router first.'],
            actions: [{ label: ['Co nie działa?', 'What is not working?'], go: { goal: 'diagnose' } }, { label: ['Otwórz zasilanie routera', 'Open router power'], go: { href: `${SETTINGS}#system-power-reboot` } }],
            say: ['przywroc ustawieni fabryczn', 'fabryczn', 'zresetowac router', 'zresetuj router', 'factory reset', 'factory settings', 'reset router'],
        },
        {
            id: 'notifications', title: ['Powiadomienia na telefonie', 'Notifications on the phone'],
            answer: ['Otwórz tę stronę na telefonie, który ma je dostawać, i włącz powiadomienia.',
                'Open this page on the phone that should receive them and turn notifications on.'],
            actions: [{ label: ['Otwórz powiadomienia', 'Open notifications'], go: { wizard: 'phone-notifications' } }],
            say: ['nie dostaj alert telefon', 'nie dostaj powiadomien', 'wlacz powiadomieni telefon', 'powiadomieni', 'phone notification', 'notification', 'powiadomieni nie przychodz', 'wylacz powiadomieni'],
        },
        {
            id: 'remote', title: ['Dostęp spoza domu', 'Access from outside the home'],
            answer: ['Włącz dostęp spoza domu i dodaj swój telefon. Potem połączysz się z domem z dowolnego miejsca.',
                'Turn on access from outside the home and add your phone. Then you can reach home from anywhere.'],
            actions: [{ label: ['Otwórz dostęp zdalny', 'Open remote access'], go: { wizard: 'remote-access' } }],
            say: ['dostep domu wyjezdzie', 'domu wyjezdzie', 'dostac plik domu prac', 'plik domu', 'polacz domem telefon', 'polacz domem', 'vpn', 'spoza domu', 'poza domem', 'dostep zdaln', 'wireguard', 'remote access', 'outside home', 'polaczyc domem wakacj', 'zdalny dostep'],
        },
        {
            id: 'printer', title: ['Drukarka', 'Printer'],
            answer: ['Podłącz drukarkę do sieci i zatwierdź ją. W ustawieniach drukarki udostępnisz ją domownikom.',
                'Connect the printer and approve it. Share it with the household in the printer settings.'],
            actions: [{ label: ['Ustaw drukarkę', 'Set up the printer'], go: { wizard: 'printer' } }],
            say: ['drukark nie druk', 'drukark nie dzial', 'dodac drukark', 'drukark', 'drukowa', 'printer not work', 'printer', 'printing', 'nie moge drukowa'],
        },
        {
            id: 'casting', title: ['Chromecast, AirPlay i inteligentny dom', 'Chromecast, AirPlay and smart home'],
            answer: ['Gdy telefon i telewizor są w różnych strefach, włącz przesyłanie i wskaż oba urządzenia.',
                'When the phone and the TV are in different zones, turn on casting and choose both devices.'],
            actions: [{ label: ['Telewizor i Chromecast', 'TV and Chromecast'], go: { wizard: 'casting' } }],
            say: ['podlaczyc chromecast', 'chromecast', 'airplay', 'inteligentn dom', 'smart home'],
        },
        {
            id: 'camera', title: ['Kamera', 'Camera'],
            answer: ['Podłącz kamerę i zatwierdź ją jako nowe urządzenie. Potem wskaż ją w ustawieniach kamer.',
                'Connect the camera and approve it as a new device. Then choose it in the camera settings.'],
            actions: [{ label: ['Ustaw kamery', 'Set up cameras'], go: { wizard: 'cameras' } }],
            say: ['nie widze kamer', 'kamer nie dzial', 'podlaczyc kamer', 'kamer', 'camera'],
        },
        {
            id: 'language', title: ['Język', 'Language'],
            answer: ['Język zmienisz w Ustawieniach, w preferencjach interfejsu.', 'Change the language in Settings, under interface preferences.'],
            actions: [{ label: ['Otwórz ustawienia języka', 'Open language settings'], go: { href: `${SETTINGS}#settings-section-interface` } }],
            say: ['angielski', 'polski jezyk', 'zmien jezyk', 'jezyk', 'change language', 'language'],
        },
        {
            id: 'admin-key', title: ['Logowanie administratora', 'Administrator sign-in'],
            answer: ['Logujesz się kluczem dostępu, więc nie ma hasła do zmiany. Nowy klucz dodasz tutaj, a stary usuniesz w „Więcej opcji”.',
                'You sign in with a passkey, so there is no password to change. Add a new key here; remove an old one under More options.'],
            actions: [{ label: ['Otwórz klucze', 'Open keys'], go: { wizard: 'admin-keys' } }],
            say: ['zmien hasl admin', 'hasl admin', 'dodac klucz dostep', 'klucz dostep', 'klucz bezpieczenstw', 'add passkey', 'passkey', 'admin password', 'security key', 'zgubil klucz', 'lost my key', 'lost key'],
        },
        {
            id: 'lost-phone', title: ['Zgubiony telefon', 'Lost phone'],
            answer: ['Zablokuj telefon na liście urządzeń. Jeśli logujesz się nim do panelu, usuń też jego klucz dostępu.',
                'Block the phone in the device list. If you sign in with it, also remove its passkey.'],
            actions: [{ label: ['Lista urządzeń', 'List of devices'], go: { goal: 'people' } }, { label: ['Klucze dostępu', 'Passkeys'], go: { wizard: 'admin-keys' } }],
            say: ['zgubil telefon', 'skradzion telefon', 'ukradl telefon', 'lost phone', 'stolen phone'],
        },
        {
            id: 'static-ip', title: ['Stały adres IP', 'Fixed IP address'],
            answer: ['Na stronie Urządzenia otwórz menu urządzenia i wybierz „Stały adres IP”.', 'On the Devices page open the device’s menu and choose “Fixed IP address”.'],
            actions: [{ label: ['Otwórz Urządzenia', 'Open Devices'], go: { href: '/admin/devices' } }],
            say: ['ustaw staly adres', 'staly adres', 'stale ip', 'fixed address', 'static ip', 'fixed ip'],
        },
        {
            id: 'open-port', title: ['Otwarcie portu', 'Open a port'],
            answer: ['Nie otwieram portów z internetu, bo naraża to dom. Do swoich urządzeń połączysz się przez VPN.',
                'I do not open ports to the internet, because that exposes your home. Use the VPN to reach your devices.'],
            actions: [{ label: ['Otwórz dostęp zdalny', 'Open remote access'], go: { wizard: 'remote-access' } }],
            say: ['otworz port', 'otworzyc port', 'przekierowa port', 'open port', 'port forwarding', 'forward port'],
        },
        {
            id: 'zones', title: ['Czym są strefy', 'What zones are'],
            answer: ['Strefa to grupa urządzeń z tymi samymi zasadami. Goście mają internet, ale nie widzą urządzeń domowników.',
                'A zone is a group of devices with the same rules. Guests have internet but cannot see the household’s devices.'],
            actions: [{ label: ['Pokaż strefy', 'Show zones'], go: { view: 'home' } }],
            say: ['co to stref', 'stref', 'what zone', 'zones', 'zone'],
        },
        {
            id: 'quarantine', title: ['Czym jest kwarantanna', 'What quarantine is'],
            answer: ['Nowe urządzenie czeka w kwarantannie, aż zdecydujesz, co z nim zrobić. Do tego czasu nie ma internetu.',
                'A new device waits in quarantine until you decide what to do with it. Until then it has no internet.'],
            actions: [{ label: ['Sprawy do decyzji', 'Items to review'], go: { goal: 'decisions' } }],
            say: ['kwarantann', 'izolacj', 'quarantine', 'isolation'],
        },
        {
            id: 'vlan-dns', title: ['Co to jest DNS i VLAN', 'What DNS and VLAN are'],
            answer: ['DNS zamienia nazwę strony na adres, dzięki temu router może blokować strony. VLAN dzieli jedną sieć na oddzielone części, w tym domu to strefy.',
                'DNS turns a website name into an address, which lets the router block sites. A VLAN splits one network into separate parts, in this home those are the zones.'],
            actions: [],
            say: ['co to dns', 'co to vlan', 'what dns', 'what vlan'],
        },
        {
            id: 'assistant', title: ['Asystent AI', 'AI assistant'],
            answer: ['Włączysz go i wyłączysz w Ustawieniach. Działa na routerze.', 'Turn it on or off in Settings. It runs on the router.'],
            actions: [{ label: ['Otwórz ustawienia asystenta', 'Open assistant settings'], go: { href: `${SETTINGS}#settings-section-voice_assistant` } }],
            say: ['wylacz asystent', 'wlacz asystent', 'asystent', 'ai assistant', 'assistant'],
        },
        {
            id: 'settings', title: ['Ustawienia routera', 'Router settings'],
            answer: ['Najczęstsze ustawienia są w temacie „Router i ustawienia”. Pełną listę znajdziesz pod „Zaawansowane”.', 'The most common settings are in the topic “Router and settings”. The full list is under “Advanced”.'],
            actions: [{ label: ['Router i ustawienia', 'Router and settings'], go: { goal: 'router' } }],
            say: ['gdzie ustawieni', 'ustawieni', 'where settings', 'router settings', 'settings', 'zaawansowan ustawieni'],
        },
        {
            id: 'timezone', title: ['Strefa czasowa', 'Time zone'],
            answer: ['Strefę czasową wybiera się przy pierwszej konfiguracji routera. W panelu nie ma jej zmiany.',
                'The time zone is chosen during the router’s first setup. The panel cannot change it.'],
            actions: [],
            say: ['zmien stref czasow', 'stref czasow', 'timezone', 'time zone'],
        },
        {
            id: 'wifi-down', title: ['Telefon nie łączy się z Wi-Fi', 'The phone does not join Wi-Fi'],
            answer: ['Wyłącz i włącz Wi-Fi w telefonie, a potem zeskanuj kod QR. Jeśli telefon jest połączony, ale nie ma internetu, sprawdzę, co go zatrzymuje.',
                'Turn Wi-Fi off and on again on the phone, then scan the QR code. If the phone is connected but has no internet, I will check what stops it.'],
            actions: [{ label: ['Pokaż kod QR', 'Show the QR code'], go: { goal: 'wifi' } }, { label: ['Sprawdź urządzenie', 'Check a device'], go: { diagnose: 'device' } }],
            say: ['wifi przerywa', 'telefon przerywa wifi', 'wifi nie dzial', 'nie laczy wifi', 'telefon nie laczy wifi', 'nie moge polaczyc wifi', 'nie widze wifi', 'nie ma wifi', 'wifi not work', 'cannot connect wifi', 'phone not connect wifi', 'wifi drops', 'wifi disconnects'],
        },
        {
            id: 'wifi-radio', title: ['Kanał, pasmo lub ukrycie Wi-Fi', 'Wi-Fi channel, band or hiding'],
            answer: ['Znajdziesz to w ustawieniach Wi-Fi, w „Więcej opcji”. Po zapisaniu urządzenia na chwilę stracą połączenie.',
                'You find these in the Wi-Fi settings, under More options. After saving, devices lose the connection for a moment.'],
            actions: [{ label: ['Otwórz ustawienia Wi-Fi', 'Open Wi-Fi settings'], go: { wizard: 'wifi-settings' } }],
            say: ['zmien kanal wifi', 'zmienic kanal wifi', 'ukryc wifi', 'ukryj wifi', 'wifi 5 ghz', 'wifi 2.4 ghz', 'pasmo wifi', 'hide wifi', 'change wifi channel', 'wifi band'],
        },
        {
            id: 'wifi-on', title: ['Konfiguracja Wi-Fi', 'Set up Wi-Fi'],
            answer: ['Tutaj ustawisz nazwę i hasło sieci.',
                'Here you set the network name and password.'],
            actions: [{ label: ['Otwórz Wi-Fi', 'Open Wi-Fi'], go: { wizard: 'wifi-settings' } }],
            say: ['wlacz wifi', 'wlaczyc wifi', 'skonfigur wifi', 'ustaw wifi', 'ustawic wifi', 'turn on wifi', 'set up wifi'],
        },
        {
            id: 'device-down', title: ['Nie działa jedno urządzenie', 'One device does not work'],
            answer: ['Wybierz urządzenie, a powiem, czy jest w sieci i czy coś wstrzymuje mu internet.',
                'Choose the device. I will say whether it is online and whether something holds back its internet.'],
            actions: [{ label: ['Sprawdź urządzenie', 'Check a device'], go: { diagnose: 'device' } }],
            say: ['urzadzeni nie dzial', 'telefon nie dzial', 'telefon nie ma internet', 'laptop nie ma internet', 'komputer nie ma internet', 'telewizor nie ma internet', 'telewizor nie dzial', 'dzieck nie ma internet',
                'tylko jednym urzadzeni', 'konsol nie dzial', 'komputer nie dzial', 'laptop nie dzial', 'tablet nie dzial', 'device not work', 'device no internet', 'phone no internet', 'tv no internet'],
        },
        {
            id: 'resume', title: ['Przywrócenie internetu', 'Give the internet back'],
            answer: ['Kliknij imię osoby, której internet jest wstrzymany, a wróci od razu.',
                'Tap the name of the person whose internet is paused and it comes back at once.'],
            actions: [{ label: ['Wznów internet', 'Resume the internet'], go: { goal: 'control' } }, { label: ['Sprawdź urządzenie', 'Check a device'], go: { diagnose: 'device' } }],
            say: ['wznow internet', 'wznowic internet', 'przywroc internet', 'przywrocic internet', 'wlacz internet', 'wlaczyc internet', 'oddaj internet', 'resume internet', 'turn on internet', 'unpause'],
        },
        {
            id: 'bonus', title: ['Dodatkowy czas dla dziecka', 'Extra time for a child'],
            answer: ['Jeśli osoba ma ciszę nocną, w Zasadach znajdziesz przy niej przycisk „+30 min dziś”.',
                'If the person has a bedtime, Rules shows a “+30m today” button next to it.'],
            actions: [{ label: ['Otwórz Zasady', 'Open Rules'], go: { view: 'rules' } }],
            say: ['minut wiecej', '30 minut wiecej', 'dzieck minut wiecej', 'wiecej czas', 'dodatkow czas', 'przedluz czas', 'przedluzyc czas', 'bonus', 'more time', 'extra time', 'extend time'],
        },
        {
            id: 'block-leaks', title: ['Strona działa mimo blokady', 'A blocked site still opens'],
            answer: ['Sprawdź, czy telefon nie używa danych komórkowych zamiast Wi-Fi i czy nie ma włączonego VPN. Reguła dla osoby działa tylko na urządzeniach do niej przypisanych.',
                'Check that the phone is not using mobile data instead of Wi-Fi and has no VPN on. A rule for a person works only on devices assigned to them.'],
            actions: [{ label: ['Sprawdź stronę', 'Check a website'], go: { diagnose: 'site' } }, { label: ['Przypisane urządzenia', 'Assigned devices'], go: { goal: 'people' } }],
            say: ['dzial mimo blokad', 'mimo blokad', 'blokad nie dzial', 'obchodzi blokad', 'ominac blokad', 'omija blokad', 'still opens', 'block not work', 'bypass block'],
        },
        {
            id: 'social', title: ['Media społecznościowe', 'Social media'],
            answer: ['W Zasadach wybierz, kogo ma dotyczyć, i włącz „Media społecznościowe”. Obejmuje m.in. TikToka, Instagrama i Facebooka.',
                'In Rules choose who it applies to and turn on “Social media”. It covers TikTok, Instagram, Facebook and more.'],
            actions: [{ label: ['Otwórz Zasady', 'Open Rules'], go: { view: 'rules' } }],
            say: ['zablok medi spolecznosciow', 'medi spolecznosciow', 'spolecznosciow', 'social media', 'block social media'],
        },
        {
            id: 'gambling', title: ['Hazard i zakłady', 'Gambling and betting'],
            answer: ['W Zasadach wybierz, kogo ma dotyczyć, i włącz „Hazard i zakłady”.', 'In Rules choose who it applies to and turn on “Gambling & betting”.'],
            actions: [{ label: ['Otwórz Zasady', 'Open Rules'], go: { view: 'rules' } }],
            say: ['zablok hazard', 'hazard', 'kasyn', 'bukmacher', 'gambling', 'block gambling', 'casino', 'betting'],
        },
        {
            id: 'games', title: ['Gry', 'Games'],
            answer: ['Nie mam jednego przełącznika na wszystkie gry. Możesz zablokować adres konkretnej gry, np. roblox.com, albo wstrzymać internet osobie.',
                'I have no single switch for all games. You can block one game’s address, e.g. roblox.com, or pause a person’s internet.'],
            actions: [{ label: ['Zablokuj stronę gry', 'Block a game’s website'], go: { wizard: 'block-site' } }, { label: ['Wstrzymaj internet', 'Pause the internet'], go: { wizard: 'quick-pause' } }],
            say: ['zablok gry', 'zablok gier', 'blokad gier', 'ogranicz gry', 'ograniczyc gry', 'block games', 'block gaming', 'limit games'],
        },
        {
            id: 'ai-services', title: ['ChatGPT i inne usługi AI', 'ChatGPT and other AI services'],
            answer: ['Wybierz osoby i urządzenia, które mogą korzystać z usług AI. Godziny, wybrane usługi i statystyki są na stronie „Dostęp do usług AI”.',
                'Choose the people and devices that may use AI services. Hours, single services and usage are on the “AI services access” page.'],
            actions: [{ label: ['Wybierz, kto może korzystać', 'Choose who may use them'], go: { wizard: 'ai-access' } }, { label: ['Godziny i statystyki', 'Hours and usage'], go: { href: '/admin/ai-access' } }],
            say: ['chatgpt', 'zablok chatgpt', 'dziec uzywa chatgpt', 'zablok ai', 'dostep ai', 'uslug ai', 'sztuczn inteligenc', 'gemini', 'copilot', 'block chatgpt', 'block ai', 'ai services'],
        },
        {
            id: 'safesearch', title: ['Bezpieczne wyszukiwanie i YouTube', 'Safe search and YouTube'],
            answer: ['Bezpieczne wyszukiwanie ukrywa treści dla dorosłych w wynikach i włącza tryb ograniczony YouTube. Wybierz urządzenia i osoby, których ma dotyczyć.',
                'Safe search hides adult content in results and turns on YouTube Restricted Mode. Choose the devices and people it applies to.'],
            actions: [{ label: ['Wybierz urządzenia i osoby', 'Choose devices and people'], go: { wizard: 'safe-search' } }],
            say: ['bezpieczn wyszukiwani', 'safesearch', 'safe search', 'tryb ograniczon youtube', 'youtube dla dziec', 'restricted mode', 'youtube kids'],
        },
        {
            id: 'child-activity', title: ['Co dziecko robi w internecie', 'What a child does online'],
            answer: ['Router nie widzi treści stron ani wiadomości. Może pokazać, z jakimi adresami łączy się urządzenie, jeśli włączysz takie zbieranie danych w ustawieniach prywatności. Warto powiedzieć o tym dziecku.',
                'The router cannot see page contents or messages. It can show which addresses a device connects to, if you turn that collection on in the privacy settings. It is fair to tell your child.'],
            actions: [{ label: ['Zobacz cele ruchu', 'See traffic destinations'], go: { href: '/admin/traffic-destinations' } }, { label: ['Ustawienia prywatności', 'Privacy settings'], go: { href: `${SETTINGS}#privacy` } }],
            say: ['widzisz co pisze', 'czytasz wiadomosc', 'widzisz wiadomosc', 'kto oglad', 'ile dzieck siedzi internet', 'co dzieck oglada', 'co robi dzieck internet', 'jaki stron odwiedza', 'stron odwiedza dzieck', 'histori przegladani', 'histori stron', 'sledzic dzieck', 'what child online', 'browsing history', 'websites visited'],
        },
        {
            id: 'requests', title: ['Prośby o odblokowanie', 'Requests to unblock'],
            answer: ['Prośby domowników czekają w sprawach do decyzji. Tam je zatwierdzisz albo odrzucisz.',
                'Household requests wait in the items to review. Approve or decline them there.'],
            actions: [{ label: ['Sprawy do decyzji', 'Items to review'], go: { goal: 'decisions' } }],
            say: ['prosb', 'prosb odblokowani', 'prosb dzieck', 'prosb dzieck odblokowani', 'dzieck prosi', 'unlock request', 'unblock request', 'child asks'],
        },
        {
            id: 'move-device', title: ['Przeniesienie urządzenia do strefy', 'Move a device to a zone'],
            answer: ['Wybierz urządzenie i grupę, do której ma należeć. Zmianę możesz od razu cofnąć.',
                'Choose the device and the group it should belong to. You can undo the change at once.'],
            actions: [{ label: ['Przenieś urządzenie', 'Move a device'], go: { wizard: 'move-zone' } }],
            say: ['przenies urzadzeni', 'przeniesc urzadzeni', 'przeniesc innej stref', 'przenies innej stref', 'zmien stref urzadzeni', 'zmienic stref urzadzeni', 'move device', 'change zone'],
        },
        {
            id: 'remove-person', title: ['Usunięcie domownika', 'Remove a household member'],
            answer: ['Na stronie Użytkownicy otwórz menu osoby i wybierz usunięcie. Tego nie da się cofnąć. Jeśli chcesz tylko odebrać dostęp, wyłącz konto w profilu osoby.',
                'On the Users page open the person’s menu and choose delete. This cannot be undone. To only withdraw access, disable the account in the person’s profile.'],
            actions: [{ label: ['Otwórz Użytkowników', 'Open Users'], go: { href: '/admin/users' } }, { label: ['Profile domowników', 'People’s profiles'], go: { goal: 'people' } }],
            say: ['usun domownik', 'usunac domownik', 'usun osob', 'usunac osob', 'usun dzieck', 'usun konto', 'usunac konto', 'remove person', 'delete person', 'delete user', 'remove member'],
        },
        {
            id: 'person-role', title: ['Rola domownika', 'A person’s role'],
            answer: ['Otwórz profil osoby i „Edytuj dane i rolę domownika”. Do wyboru są: domownik, dziecko i osoba wspierana.',
                'Open the person’s profile and “Edit person details & role”. Choose member, child or assisted person.'],
            actions: [{ label: ['Profile domowników', 'People’s profiles'], go: { goal: 'people' } }],
            say: ['zmien role', 'zmienic role', 'role dzieck', 'zmienic role dzieck', 'zmien imie', 'zmienic imie', 'change role', 'child role'],
        },
        {
            id: 'member-login', title: ['Logowanie domownika', 'Sign-in for a household member'],
            answer: ['Otwórz profil osoby i wybierz „Daj dostęp do logowania”. Osoba skanuje kod swoim telefonem i tworzy klucz dostępu.',
                'Open the person’s profile and choose “Give sign-in access”. They scan the code with their phone and create a passkey.'],
            actions: [{ label: ['Profile domowników', 'People’s profiles'], go: { goal: 'people' } }],
            say: ['domownik loguje', 'domownik zalogowa', 'logowani domownik', 'logowani dzieck', 'dzieck zalogowa', 'zalogowac telefon', 'link domownik', 'member sign in', 'child sign in', 'family sign in'],
        },
        {
            id: 'browser', title: ['Przeglądarka GADNET', 'GADNET Browser'],
            answer: ['To przeglądarka, która stosuje zasady domu na każdym urządzeniu, na którym osoba się zaloguje. Pobierzesz ją z routera. Nie ma jeszcze wersji na iPhone’a i iPada.',
                'It is a browser that applies the home’s rules on any device the person signs in on. Download it from the router. There is no iPhone or iPad version yet.'],
            actions: [{ label: ['Otwórz instalację', 'Open installation'], go: { wizard: 'browser-install' } }],
            say: ['przegladark', 'przegladark gadnet', 'zainstaluj przegladark', 'zainstalowac przegladark', 'sparuj przegladark', 'sparowac przegladark', 'gadnet browser', 'install browser', 'pair browser'],
        },
        {
            id: 'login-trouble', title: ['Nie mogę się zalogować', 'I cannot sign in'],
            answer: ['Domownikowi pokaż nowy kod w jego profilu. Administrator odzyskuje dostęp frazą odzyskiwania, więc utwórz ją wcześniej i schowaj poza domową siecią.',
                'Show a household member a new code in their profile. An administrator regains access with the recovery phrase, so create it in advance and keep it offline.'],
            actions: [{ label: ['Fraza odzyskiwania', 'Recovery phrase'], go: { wizard: 'recovery' } }, { label: ['Profile domowników', 'People’s profiles'], go: { goal: 'people' } }],
            say: ['nie pamietam hasl router', 'hasl panel', 'polacz telefon panel', 'wejsc panel telefon', 'zmienil telefon nie moge wejsc panel', 'nie moge wejsc panel', 'zmienil telefon', 'nie moge zalogowa', 'nie moze zalogowa', 'fraz odzyskiwani', 'odzyskaj dostep', 'odzyskac dostep', 'utracil dostep', 'cannot sign in', 'cannot log in', 'can t log in', 'recovery phrase', 'recover access', 'reset password', 'forgot router password'],
        },
        {
            id: 'second-admin', title: ['Drugie urządzenie administratora', 'A second administrator device'],
            answer: ['W kluczach administratora dodasz klucz dostępu na kolejnym swoim urządzeniu. Dzięki temu zgubiony telefon nie odetnie Cię od panelu.',
                'Under administrator keys you add a passkey on another device of yours. A lost phone then does not lock you out.'],
            actions: [{ label: ['Otwórz klucze', 'Open keys'], go: { wizard: 'admin-keys' } }],
            say: ['drug telefon admin', 'drug administrator', 'drug urzadzeni admin', 'telefon jako admin', 'dodaj administrator', 'second admin', 'another admin'],
        },
        {
            id: 'sessions', title: ['Kto jest zalogowany', 'Who is signed in'],
            answer: ['Strona aktywnych sesji pokazuje, kto jest zalogowany. Tam też zakończysz wybrane logowania.',
                'The active sessions page shows who is signed in. You can end chosen sign-ins there.'],
            actions: [{ label: ['Otwórz aktywne sesje', 'Open active sessions'], go: { href: '/admin/active-sessions' } }],
            say: ['kto zalogowan', 'wyloguj wszystk', 'wylogowac wszystk', 'wyloguj', 'aktywn sesj', 'who logged in', 'who signed in', 'sign out everyone', 'active sessions'],
        },
        {
            id: 'remote-scam', title: ['Ktoś dzwoni i każe coś zainstalować', 'Someone calls and asks you to install something'],
            answer: ['Rozłącz się i niczego nie instaluj. Bank nigdy o to nie prosi. Zadzwoń do banku na numer z karty. Tarcza bankowości dodatkowo blokuje zdalne sterowanie, gdy otwarta jest strona banku.',
                'Hang up and install nothing. Your bank never asks for this. Call the bank on the number on your card. The banking shield also blocks remote control while a bank page is open.'],
            actions: [{ label: ['Włącz tarczę w Zasadach', 'Turn the shield on in Rules'], go: { view: 'rules' } }],
            say: ['telefon bank', 'dziwn telefon bank', 'dostal telefon bank', 'oszust dzwoni', 'anydesk', 'teamviewer', 'zdaln pulpit', 'dzwoni bank', 'dzwoni zainstalowac', 'zainstalowac anydesk', 'dzwoni kaze zainstalowac anydesk', 'ochron babci', 'ochron senior', 'ochron babci oszust', 'remote desktop', 'bank calls'],
        },
        {
            id: 'countries', title: ['Blokada krajów', 'Block countries'],
            answer: ['W Ustawieniach wybierzesz kraje, z którymi router nie będzie się łączył. Najpierw potrzebna jest baza krajów, opis jest na tej samej stronie.',
                'In Settings you choose countries the router will not connect to. It needs a country database first, described on the same page.'],
            actions: [{ label: ['Otwórz blokadę krajów', 'Open country blocking'], go: { href: `${SETTINGS}#settings-geoblock` } }],
            say: ['zablok kraj', 'blokad kraj', 'kraj', 'geoblokad', 'geo blocking', 'block country', 'block countries', 'geo block'],
        },
        {
            id: 'provider', title: ['Dostawca internetu', 'Internet provider'],
            answer: ['Podłącz kabel nowego dostawcy do portu internetu. Jeśli dostawca podał login i hasło (PPPoE), wpisz je w ustawieniach dostawcy. Tam też jest zapasowe łącze.',
                'Plug the new provider’s cable into the internet port. If the provider gave you a login and password (PPPoE), enter them in the provider settings. The spare link is there too.'],
            actions: [{ label: ['Ustawienia dostawcy', 'Provider settings'], go: { wizard: 'provider' } }, { label: ['Sprawdź internet', 'Check the internet'], go: { diagnose: 'internet' } }],
            say: ['nowego dostawc', 'zmian dostawc', 'zmienic dostawc', 'dostawc internet', 'zmian dostawc internet', 'pppoe', 'zapasow internet', 'zapasow lacz', 'lte zapasow', 'new provider', 'change provider', 'backup internet', 'spare internet'],
        },
        {
            id: 'tv-console', title: ['Telewizor lub konsola', 'TV or games console'],
            answer: ['Połącz sprzęt z Wi-Fi albo kablem. Pojawi się w sprawach do decyzji i tam go zatwierdzisz. Jeśli telefon nie widzi telewizora, włącz przesyłanie obrazu.',
                'Connect it to Wi-Fi or by cable. It appears in the items to review, where you approve it. If the phone cannot see the TV, turn on casting.'],
            actions: [{ label: ['Sprawy do decyzji', 'Items to review'], go: { goal: 'decisions' } }, { label: ['Telewizor i Chromecast', 'TV and Chromecast'], go: { wizard: 'casting' } }],
            say: ['podlaczyc glosnik', 'podlacz glosnik', 'dodac telewizor', 'dodac konsol', 'podlaczyc telewizor', 'podlacz telewizor', 'podlaczyc konsol', 'podlacz konsol', 'podlaczyc playstation', 'podlaczyc xbox', 'nie widzi telewizor', 'connect tv', 'connect console', 'tv not find', 'tv cannot find chromecast'],
        },
        {
            id: 'switch', title: ['Przełącznik sieciowy (switch)', 'Network switch'],
            answer: ['Podłącz go kablem do wolnego portu routera. Rozpoznany switch zobaczysz na stronie Porty.',
                'Connect it by cable to a free port on the router. A recognised switch appears on the Ports page.'],
            actions: [{ label: ['Otwórz Porty', 'Open Ports'], go: { href: '/admin/ports' } }],
            say: ['switch', 'podlaczyc switch', 'przelacznik siec', 'network switch', 'connect switch'],
        },
        {
            id: 'health', title: ['Temperatura i stan routera', 'Router temperature and health'],
            answer: ['Statystyki pokazują temperaturę, czas pracy i usługi routera. Jeśli się grzeje, odsłoń go i odsuń od innych urządzeń.',
                'Statistics show the router’s temperature, uptime and services. If it runs hot, uncover it and keep it away from other devices.'],
            actions: [{ label: ['Pokaż stan routera', 'Show router health'], go: { view: 'stats' } }],
            say: ['router grzeje', 'temperatur router', 'temperatur', 'router glosn', 'router gorac', 'stan router', 'router hot', 'router temperature', 'router health'],
        },
        {
            id: 'version', title: ['Wersja routera', 'Router version'],
            answer: ['Wersję i stan aktualizacji pokazuje temat „Router i ustawienia”.', 'The topic “Router and settings” shows the version and the update status.'],
            actions: [{ label: ['Router i ustawienia', 'Router and settings'], go: { goal: 'router' } }],
            say: ['wersj router', 'jaka wersj', 'router version', 'which version'],
        },
        {
            id: 'theme', title: ['Jasny lub ciemny wygląd', 'Light or dark look'],
            answer: ['Kliknij ikonę słońca lub księżyca na górze strony.', 'Click the sun or moon icon at the top of the page.'],
            actions: [],
            say: ['ciemn motyw', 'jasn motyw', 'zmien motyw', 'zmienic motyw', 'motyw', 'ciemn tryb', 'dark mode', 'light mode', 'theme'],
        },
        {
            id: 'expert', title: ['Tryb Ekspert', 'Expert mode'],
            answer: ['Na górze strony jest przełącznik „Dom / Ekspert”. Ekspert pokazuje więcej szczegółów technicznych, ale niczego nie zmienia w sieci.',
                'The “Home / Expert” switch is at the top of the page. Expert shows more technical details but changes nothing in the network.'],
            actions: [],
            say: ['tryb ekspert', 'ekspert', 'expert mode', 'expert'],
        },
        {
            id: 'map', title: ['Mapa sieci', 'Network map'],
            answer: ['Mapa pokazuje, co jest podłączone i w której grupie.', 'The map shows what is connected and in which group.'],
            actions: [{ label: ['Pokaż mapę', 'Show the map'], go: { goal: 'map' } }],
            say: ['mapa siec', 'mape siec', 'mapa', 'mape', 'network map'],
        },
        {
            id: 'stats', title: ['Statystyki i dziennik', 'Statistics and activity log'],
            answer: ['W Statystykach zobaczysz blokady, ruch oraz historię zmian i alertów.', 'Statistics show blocks, traffic and the history of changes and alerts.'],
            actions: [{ label: ['Otwórz Statystyki', 'Open Statistics'], go: { view: 'stats' } }],
            say: ['statystyk', 'logi', 'dziennik', 'histori zdarzen', 'histori zmian', 'co dzialo', 'co dzialo nocy', 'co wydarzylo', 'statistics', 'logs', 'what happened'],
        },
        {
            id: 'alerts', title: ['Alerty i nietypowy ruch', 'Alerts and unusual traffic'],
            answer: ['Alert znaczy, że urządzenie zachowało się inaczej niż zwykle albo coś zostało zatrzymane. Nie zawsze to zagrożenie. Otwórz listę: przy każdym zdarzeniu jest napisane, co zrobić.',
                'An alert means a device behaved differently than usual or something was stopped. It is not always a threat. Open the list: each event says what to do.'],
            actions: [{ label: ['Pokaż zdarzenia', 'Show events'], go: { wizard: 'network-events' } }, { label: ['Historia zdarzeń', 'Activity history'], go: { view: 'stats' } }, { label: ['Ustawienia alertów', 'Alert settings'], go: { href: '/admin/push-protection#alerts' } }],
            say: ['alert', 'alert znaczy', 'dostalem alert znaczy', 'anomali', 'nietypow ruch', 'ostrzezeni bezpieczenstw', 'anomaly', 'unusual traffic'],
        },
        {
            id: 'message', title: ['Wiadomość do domownika', 'Message a household member'],
            answer: ['W Powiadomieniach wpiszesz wiadomość i wybierzesz osobę. Dotrze na urządzenia, na których włączono powiadomienia.',
                'In Notifications you write the message and choose the person. It reaches devices that have notifications turned on.'],
            actions: [{ label: ['Napisz wiadomość', 'Write a message'], go: { href: '/admin/push-protection#message' } }],
            say: ['wyslac wiadomosc', 'wyslij wiadomosc', 'wiadomosc domownik', 'wyslac wiadomosc domownik', 'wyslij wiadomosc domownik', 'send message', 'message family'],
        },
        {
            id: 'personal-data', title: ['Dane osobowe', 'Personal data'],
            answer: ['Na stronie prywatności pobierzesz albo usuniesz dane osoby lub urządzenia. Usunięcia nie da się cofnąć.',
                'On the privacy page you download or erase the data of a person or device. Erasing cannot be undone.'],
            actions: [{ label: ['Otwórz prywatność', 'Open privacy'], go: { href: '/admin/privacy' } }],
            say: ['usun dane', 'usunac dane', 'moje dane', 'eksport danych', 'rodo', 'dane osobowe', 'gdpr', 'delete my data', 'export data', 'personal data'],
        },
        {
            id: 'cert-warning', title: ['Ostrzeżenie o certyfikacie', 'Certificate warning'],
            answer: ['Przy adresie routera to znaczy, że urządzenie nie zna jeszcze jego certyfikatu. Pobierz go i zainstaluj na tym urządzeniu. Na każdej innej stronie zamknij kartę i nic nie wpisuj.',
                'On the router’s address it means the device does not know its certificate yet. Download it and install it on that device. On any other site close the tab and type nothing.'],
            actions: [{ label: ['Otwórz certyfikat routera', 'Open the router certificate'], go: { href: '/admin/certificates#backups' } }],
            say: ['ostrzezeni certyfika', 'certyfika', 'stron niezabezpieczon', 'niezabezpieczon', 'polaczeni nie jest prywatn', 'certificate warning', 'certificate', 'not secure', 'connection not private'],
        },
        {
            id: 'ip-address', title: ['Adres IP urządzenia', 'A device’s IP address'],
            answer: ['Adres każdego urządzenia widać na liście urządzeń.', 'The list of devices shows each device’s address.'],
            actions: [{ label: ['Lista urządzeń', 'List of devices'], go: { goal: 'people' } }],
            say: ['jaki adres ip', 'moj adres ip', 'mam adres ip', 'adres ip', 'my ip address', 'ip address'],
        },
        {
            id: 'dns-server', title: ['Zmiana serwera DNS', 'Change the DNS server'],
            answer: ['To ustawienie dla zaawansowanych. Zmień je tylko wtedy, gdy wiesz, po co. Blokady stron działają bez tego.',
                'This is an advanced setting. Change it only if you know why. Website blocks work without it.'],
            actions: [{ label: ['Otwórz serwery DNS', 'Open DNS servers'], go: { href: '/admin/dns-filter#upstream' } }],
            say: ['zmien dns', 'zmienic dns', 'serwer dns', 'ustaw dns', 'change dns', 'dns server'],
        },
        {
            id: 'hello', title: ['Dzień dobry', 'Hello'],
            answer: ['Dzień dobry! Powiedz, co chcesz zrobić albo co nie działa.', 'Hello! Tell me what you want to do or what is not working.'],
            actions: [{ label: ['Coś nie działa', 'Something is not working'], go: { goal: 'diagnose' } }],
            say: ['dzien dobry', 'czesc', 'hej', 'witaj', 'dobry wieczor', 'hello', 'hi', 'good morning'],
        },
        {
            id: 'thanks', title: ['Dziękuję', 'Thank you'],
            answer: ['Proszę bardzo! Pytaj, kiedy tylko chcesz.', 'You are welcome! Ask me any time.'],
            actions: [],
            say: ['dziekuj', 'dzieki', 'thanks', 'thank you'],
        },
        {
            id: 'chameleon-colors', title: ['Kolory kameleona', 'Chameleon colours'],
            answer: ['Zielony oznacza spokój, turkusowy nowe powiadomienie, żółty sprawę do sprawdzenia, a czerwony zagrożenie lub awarię. Dokładny powód jest zawsze na górze strony.',
                'Green means all is well, turquoise a new notification, amber something to check, and red a threat or failure. The exact reason is always shown at the top of the page.'],
            actions: [{ label: ['Sprawdź stan ochrony', 'Check protection status'], go: { goal: 'safety' } }],
            say: ['kolor kameleon', 'kameleon zolt', 'kameleon czerwon', 'kameleon turkus', 'kameleon zielon', 'znaczy kolor', 'chameleon colour', 'chameleon color', 'why chameleon'],
        },
        {
            id: 'connection-rules', title: ['Połączenia między urządzeniami', 'Connections between devices'],
            answer: ['Urządzenia w różnych strefach domyślnie się nie widzą. Wyjątek dla np. serwera NAS lub komputera dodasz w Regułach połączeń, a widoczność telewizora w ustawieniach przesyłania obrazu.',
                'Devices in different zones cannot see each other by default. Add an exception for a NAS or computer in Connection rules, or turn on casting for a TV.'],
            actions: [{ label: ['Otwórz Reguły połączeń', 'Open Connection rules'], go: { href: '/admin/connection-rules' } }, { label: ['Telewizor i Chromecast', 'TV and Chromecast'], go: { wizard: 'casting' } }],
            say: ['polacz urzadzeni miedzy stref', 'miedzy stref', 'telewizor nie widzi nas', 'nie widzi serwer nas', 'nie widzi nas', 'serwer nas', 'dostep nas', 'regul polaczen', 'polaczeni miedzy urzadzeni', 'connection rules', 'nas access', 'between zones'],
        },
        {
            id: 'wifi-off', title: ['Wyłączenie Wi-Fi', 'Turn off Wi-Fi'],
            answer: ['Wi-Fi lub sieć dla gości wyłączysz na stronie Wi-Fi. Jeśli chcesz tylko odciąć internet dzieciom na noc, wygodniejsza jest cisza nocna — nie wyłącza wtedy Wi-Fi reszcie domu.',
                'Turn Wi-Fi or the guest network off on the Wi-Fi page. If you only want to pause the kids’ internet at night, a bedtime rule is easier and leaves Wi-Fi on for everyone else.'],
            actions: [{ label: ['Otwórz Wi-Fi', 'Open Wi-Fi'], go: { href: '/admin/wifi' } }, { label: ['Ustaw ciszę nocną', 'Set a bedtime'], go: { wizard: 'policy-recipe', recipeId: 'night_quiet' } }],
            say: ['wylacz wifi noc', 'wylacz wifi gosc', 'wylacz wifi', 'wylaczyc wifi', 'turn off wifi', 'disable wifi', 'wifi off'],
        },
        {
            id: 'manage-rules', title: ['Zmiana lub usunięcie reguły', 'Edit or remove a rule'],
            answer: ['Wszystkie blokady stron, cisze nocne i tryb nauki znajdziesz w zakładce Zasady. Tam możesz je wyłączyć, zmienić albo usunąć.',
                'All website blocks, bedtimes and study mode are listed in Rules. Turn them off, change them or remove them there.'],
            actions: [{ label: ['Otwórz Zasady', 'Open Rules'], go: { view: 'rules' } }],
            say: ['usun regul', 'usunac regul', 'wylacz regul', 'zmien regul', 'moje regul', 'usun zasad', 'wylacz zasad', 'remove rule', 'delete rule', 'disable rule', 'edit rule'],
        },
        {
            id: 'zero-trust', title: ['Czym jest Zero Trust', 'What Zero Trust means'],
            answer: ['Zero Trust znaczy, że żadne nowe urządzenie nie dostaje dostępu samo z siebie. Najpierw czeka na Twoją zgodę, a urządzenia w różnych grupach nie widzą się nawzajem bez pozwolenia.',
                'Zero Trust means no new device gets access on its own. It waits for your approval first, and devices in different groups cannot see each other without permission.'],
            actions: [{ label: ['Zobacz Dom i Strefy', 'Open Home & Zones'], go: { view: 'home' } }],
            say: ['zero trust', 'zerotrust', 'co to zero trust', 'jak dzial zero trust', 'what zero trust'],
        },
        {
            id: 'member-portal', title: ['Strona domowników', 'Household member page'],
            answer: ['Na stronie domowników każda osoba może zainstalować certyfikat routera, przeglądarkę GADNET i włączyć powiadomienia na swoim urządzeniu.',
                'On the household page each person can install the router certificate, GADNET Browser and turn on notifications on their device.'],
            actions: [{ label: ['Otwórz stronę domowników', 'Open household page'], go: { href: '/admin/onboarding-page' } }, { label: ['Profile domowników', 'People’s profiles'], go: { goal: 'people' } }],
            say: ['stron domownik', 'portal domownik', 'panel domownik', 'household page', 'member page', 'member portal'],
        },
        {
            id: 'help', title: ['W czym pomagam', 'What I can help with'],
            answer: ['Powiedz, co chcesz zrobić albo co nie działa, np. „zablokuj TikToka”, „nie działa internet” albo „zmień hasło Wi-Fi”. Pokażę właściwe miejsce.',
                'Say what you want to do or what is wrong, e.g. “block TikTok”, “no internet” or “change the Wi-Fi password”. I show you the right place.'],
            actions: [{ label: ['Coś nie działa', 'Something is not working'], go: { goal: 'diagnose' } }],
            say: ['pomoc', 'co potrafisz', 'help', 'what can you'],
        },
    ];

    const fold = text => String(text || '').toLowerCase().replace(/\u0142/g, 'l')
        .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
        .replace(/wi[\s-]?fi/g, 'wifi').replace(/[^a-z0-9.]+/g, ' ').replace(/\.(?= |$)/g, '').trim();

    const FILLER = new Set(('jak gdzie czy co kto kiedy dlaczego czemu jest sa to ten ta te tego moj moja moje moge chce chcialbym chcialabym '
        + 'prosze sie mi mnie mam masz do na w we z ze dla o i a przez pod od po za u teraz dzisiaj dzis jakie jaki jaka jakies pokaz powiedz '
        + 'wlaczyc wlacz ustawic ustaw zrobic siec routerze '
        + 'swoj swoje swoim bardzo znowu ciagle chwile zeby sam sie juz tylko mojego mojej moich '
        + 'how do i can the a an my is are to in on of for from please me what where who when why it does there this show tell').split(' '));

    const SAME = [
        [/^(?:dzieci|dziecm|cork|corc|coreczk|syn(?:a|ek|ka|owi|kowi|em)?$|nastolat|kids?$|son$|daughter|children)/, 'dziecko'],
        [/^(?:net(?:a|em|u)?$|necie$|internec)/, 'internet'],
        [/^(?:smartfon|iphone|komork|samsung|xiaomi)/, 'telefon'],
        [/^(?:znika|rozlacza|zrywa)/, 'przerywa'],
        [/^(?:kolega|kolezank|kolege|znajom|tesciow)/, 'goscia'],
    ];
    const meaning = word => SAME.find(([pattern]) => pattern.test(word))?.[1] || word;

    const begins = (word, stem) => (stem.length <= 3 ? word === stem : word.startsWith(stem));
    const starts = (word, stem) => begins(word, stem) || begins(meaning(word), stem);

    function matchTopics(question) {
        const words = fold(question).split(' ').filter(Boolean);
        const meaningful = words.filter(word => !FILLER.has(word));
        return HOME_TOPICS.map(topic => {
            let best = { score: 0, cover: 0 };
            for (const phrase of topic.say) {
                const stems = phrase.split(' ');
                if (!stems.every(stem => words.some(word => starts(word, stem)))) continue;
                const score = stems.join('').length + stems.length * 3;
                const known = meaningful.filter(word => stems.some(stem => starts(word, stem))).length;
                if (score > best.score) best = { score, cover: meaningful.length ? known / meaningful.length : 1 };
            }
            return { topic, ...best };
        }).filter(hit => hit.score > 0).sort((a, b) => b.score - a.score);
    }

    const VERBS = /^(?:zmien|zmian|ustaw|wlacz|wylacz|doda|zablok|blokad|blokow|odblok|usun|podlacz|polacz|otworz|pokaz|dzial|przywroc|change|block|turn|connect|open|work|remove|delete|switch$)/;

    function nearestTopics(question, count = 3) {
        const words = fold(question).split(' ').filter(word => word.length >= 3 && !FILLER.has(word) && !VERBS.test(word));
        const stems = HOME_TOPICS.map(topic => [...new Set(topic.say.flatMap(phrase => phrase.split(' ')))].filter(stem => stem.length >= 3 && !VERBS.test(stem)));
        const weights = words.map(word => {
            const hits = stems.map(list => list.some(stem => starts(word, stem)));
            return { hits, value: 1 / (hits.filter(Boolean).length || 1) };
        });
        const near = HOME_TOPICS
            .map((topic, index) => ({ topic, index, near: weights.reduce((sum, w) => sum + (w.hits[index] ? w.value : 0), 0) }))
            .filter(row => row.near > 0)
            .sort((x, y) => y.near - x.near || x.index - y.index)
            .slice(0, count).map(row => row.topic);
        return near.length ? near : HOME_TOPICS.filter(topic => topic.id === 'help');
    }

    const SITES = {
        tiktok: 'tiktok.com', youtub: 'youtube.com', instagram: 'instagram.com', insta: 'instagram.com',
        facebook: 'facebook.com', fejs: 'facebook.com', roblox: 'roblox.com', robloks: 'roblox.com',
        netflix: 'netflix.com', netfliks: 'netflix.com', twitch: 'twitch.tv', snapchat: 'snapchat.com',
        discord: 'discord.com', diskord: 'discord.com', reddit: 'reddit.com', whatsapp: 'whatsapp.com',
        pinterest: 'pinterest.com', spotify: 'spotify.com', librus: 'librus.pl', vulcan: 'vulcan.net.pl',
        classroom: 'classroom.google.com', allegro: 'allegro.pl', olx: 'olx.pl', temu: 'temu.com', twitter: 'x.com',
    };

    function siteOf(word) {
        const known = word.includes('.') ? null : Object.keys(SITES).find(name => (name.length <= 3 ? word === name : word.startsWith(name)));
        if (known) return SITES[known];
        return /^[a-z0-9]+(?:\.[a-z0-9]+)*\.[a-z]{2,}$/.test(word) ? word.replace(/^www\./, '') : null;
    }

    const siteWords = question => fold(String(question || '').replace(/https?:\/\/(?:www\.)?/gi, '').replace(/\/\S*/g, '').replace(/\btik[\s-]+tok/gi, 'tiktok')).split(' ').filter(Boolean);

    function siteNotWorking(question) {
        const words = siteWords(question);
        const broken = /\b(?:nie (?:\w+ )?(?:dzial|otwier|laduj|wlacz|wchodz)|dlaczego|czemu|why|(?:not|cannot|can t) (?:work|open|load|get)|down\b)/.test(words.join(' '));
        return broken ? words.map(siteOf).find(Boolean) || null : null;
    }

    function siteAction(question, verbPattern) {
        const words = siteWords(question);
        const verb = words.findIndex(word => verbPattern.test(word));
        if (verb < 0) return null;
        for (const [index, word] of words.entries()) {
            if (index === verb) continue;
            const domain = siteOf(word);
            if (domain) {
                const rest = words.filter((other, at) => at !== index && at !== verb && !FILLER.has(other)).join(' ');
                return { domain, rest };
            }
        }
        return null;
    }

    function siteToBlock(question) {
        const words = siteWords(question);
        if (words.some(word => /^(?:reklam|ads?$|advert)/.test(word))) return null;
        if (words.some(word => /^(?:kto|dlaczego|czemu|who|why)$/.test(word))) return null;
        return siteAction(question, /^(?:zablokuj|zablokowac|blokuj|blokowac|block$)/);
    }

    function siteToUnblock(question) {
        const direct = siteAction(question, /^(?:odblokuj|odblokowac|dozwol|dozwolic|unblock$|allow$)/);
        if (direct) return direct;
        const words = siteWords(question);
        if (!words.some(word => /^(?:wyjatek|whitelist)/.test(word))) return null;
        const domain = words.map(siteOf).find(Boolean);
        if (!domain) return null;
        const rest = words.filter(other => siteOf(other) !== domain && !/^(?:wyjatek|whitelist|dodaj|dodac|add)$/.test(other) && !FILLER.has(other)).join(' ');
        return { domain, rest };
    }

    const UI_HINTS = {
        'tab:start': {
            title: ['Zakładka Start', 'Home tab'],
            body: ['Główny ekran z listą prostych zadań krok po kroku i stanem całej sieci. Kliknij, aby wrócić do przewodnika.', 'The main screen with step-by-step tasks and your network status. Click to return to the guide.'],
        },
        'tab:home': {
            title: ['Dom i Strefy', 'Home & Zones'],
            body: ['Wszystkie urządzenia podzielone na strefy bezpieczeństwa i domowników. Kliknij, aby zmienić strefę lub wstrzymać dostęp osobie.', 'All devices grouped by security zone and household member. Click to move devices or pause a person.'],
        },
        'tab:rules': {
            title: ['Zasady', 'Rules'],
            body: ['Gotowe scenariusze, blokowanie stron, kategorii i tarcze przed oszustwami. Każde ustawienie możesz włączyć lub wyłączyć przełącznikiem.', 'Ready scenarios, website and category blocking, and anti-scam shields. Turn each rule on or off with a switch.'],
        },
        'tab:stats': {
            title: ['Statystyki', 'Statistics'],
            body: ['Podsumowanie tego, co router zablokował, stan sprzętu oraz historia zdarzeń. Większość blokad to reklamy i śledzenie.', 'A summary of what the router blocked, hardware health and activity history. Most blocks are ads and trackers.'],
        },
        'tool:search': {
            title: ['Szybkie wyszukiwanie', 'Quick search'],
            body: ['Wpisz nazwę urządzenia, osoby, strony albo polecenie, np. „pauza” lub „Wi-Fi”. Otworzysz je też skrótem Ctrl+K.', 'Type a device, person, website or command, e.g. "pause" or "Wi-Fi". Also opens with Ctrl+K.'],
        },
        'tool:refresh': {
            title: ['Odśwież dane', 'Refresh data'],
            body: ['Pobiera najświeższy stan sieci, urządzeń i powiadomień z routera.', 'Fetches the latest status of your network, devices and notifications from the router.'],
        },
        'tool:notif': {
            title: ['Powiadomienia i decyzje', 'Notifications & decisions'],
            body: ['Tu trafiają nowe urządzenia czekające na zgodę, prośby domowników i alerty routera. Kliknij, aby otworzyć listę.', 'New devices awaiting approval, household requests and router alerts appear here. Click to open the list.'],
        },
        'tool:density': {
            title: ['Tryb Dom / Ekspert', 'Home / Expert mode'],
            body: ['Dom pokazuje prosty widok z podpowiedziami. Ekspert odkrywa szczegóły techniczne (IP, wykresy, logi) — niczego nie zmienia w działaniu sieci.', 'Home shows a simple view with tips. Expert reveals technical details (IPs, charts, logs) without changing the network.'],
        },
        'tool:theme': {
            title: ['Motyw jasny / ciemny', 'Light / dark theme'],
            body: ['Przełącza wygląd panelu między jasnym a ciemnym. Wybór zapisuje się w tej przeglądarce.', 'Switches the panel between light and dark look. Your choice is remembered in this browser.'],
        },
        'tool:advanced': {
            title: ['Narzędzia zaawansowane', 'Advanced tools'],
            body: ['Pełna lista technicznych modułów routera (porty, VLAN, certyfikaty, logi). Na co dzień nie musisz tu zaglądać.', 'Full list of technical router modules (ports, VLANs, certificates, logs). You rarely need these day to day.'],
        },

        'goal:decisions': {
            title: ['Sprawy do decyzji', 'Items to review'],
            body: ['Tu trafiają nowe urządzenia w sieci i prośby domowników o odblokowanie strony. Nowe urządzenie nie ma internetu, dopóki go nie zatwierdzisz.', 'New devices and household unblock requests wait here. A new device has no internet until you approve it.'],
        },
        'goal:control': {
            title: ['Zatrzymaj lub ogranicz internet', 'Pause or limit internet'],
            body: ['Szybka pauza na obiad, tryb nauki lub blokada wybranej strony. Zmiany działają od razu i możesz je w każdej chwili cofnąć.', 'Quick pause for dinner, study mode or a website block. Changes apply at once and can always be undone.'],
        },
        'goal:wifi': {
            title: ['Wi-Fi i kod QR', 'Wi-Fi & QR code'],
            body: ['Pokaż domownikowi lub gościowi kod QR, aby połączył się telefonem bez wpisywania hasła. Tu zmienisz też nazwę i hasło sieci.', 'Show a QR code so a phone joins without typing the password. You can also change the Wi-Fi name and password here.'],
        },
        'goal:diagnose': {
            title: ['Coś nie działa', 'Something is not working'],
            body: ['Wybierz, czy problem dotyczy całego internetu, jednej strony czy konkretnego urządzenia. Sprawdzę przyczynę i podpowiem następny krok.', 'Pick whether the problem is the whole internet, one site or one device. I check the cause and suggest the next step.'],
        },
        'goal:people': {
            title: ['Domownicy i urządzenia', 'People & devices'],
            body: ['Zobaczysz, kto jest w sieci, dodasz nową osobę lub przypiszesz sprzęt do właściciela. Zasady osoby obejmą wszystkie jej urządzenia.', 'See who is online, add a person or assign hardware to an owner. A person’s rules cover all their devices.'],
        },
        'goal:safety': {
            title: ['Sprawdź stan ochrony', 'Check protection status'],
            body: ['Pokazuje, ile niechcianych prób zatrzymał router w ostatniej dobie, czy działa tarcza bankowości i czy wszystkie usługi są sprawne.', 'Shows how many unwanted attempts the router stopped in 24 hours, whether the banking shield is on and if services are healthy.'],
        },
        'goal:router': {
            title: ['Router i ustawienia', 'Router and settings'],
            body: ['Aktualizacje, kopia zapasowa, hasło Wi-Fi, restart i dodatkowe funkcje. Każde ustawienie otwiera się z boku i nic nie zmienia się przed potwierdzeniem.', 'Updates, backup, Wi-Fi password, restart and extra features. Each setting opens at the side and asks before changing anything.'],
        },
        'goal:map': {
            title: ['Mapa sieci', 'Network map'],
            body: ['Wizualny widok podłączonych urządzeń podzielonych na strefy. Kliknij dowolne urządzenie, aby zobaczyć jego szczegóły lub zmienić strefę.', 'Visual map of connected devices grouped by zone. Click any device to inspect details or move it to another zone.'],
        },

        'control:family-break': {
            title: ['Przerwa rodzinna (45 min)', 'Family break (45 mins)'],
            body: ['Zatrzyma internet na urządzeniach dzieci na 45 minut. Twoje urządzenia i praca w domu działają dalej bez przerw.', 'Pauses internet on children’s devices for 45 minutes. Your own devices and work keep running normally.'],
        },
        'control:study': {
            title: ['Tryb nauki', 'Study mode'],
            body: ['Zostawia tylko strony z listy do nauki, blokując resztę internetu dla wybranej osoby.', 'Leaves only the websites on the learning list and blocks the rest for the chosen person.'],
        },
        'control:schedules': {
            title: ['Harmonogramy godzinowe', 'Hourly schedules'],
            body: ['Przejdziesz do zakładki Zasady, gdzie ustawisz stałe godziny snu lub nauki powtarzające się co tydzień.', 'Opens Rules, where you set recurring bedtime or study hours for the week.'],
        },
        'control:pause-person': {
            title: ['Pauza dla jednej osoby', 'Pause for one person'],
            body: ['Kliknij imię, aby od razu wstrzymać internet tej osobie na 30 minut. Kliknij drugi raz, aby wznowić wcześniej.', 'Click a name to pause that person’s internet for 30 minutes right away. Click again to resume early.'],
        },
        'control:block-site': {
            title: ['Szybka blokada strony', 'Quick website block'],
            body: ['Wpisz adres strony (np. tiktok.com) i wybierz, kogo dotyczy. Blokada zadziała od razu i pojawi się na liście w Zasadach.', 'Enter a website address (e.g. tiktok.com) and choose who it applies to. It takes effect at once and appears in Rules.'],
        },
        'wifi:qr': {
            title: ['Kod QR i hasło Wi-Fi', 'Wi-Fi QR code & password'],
            body: ['Otwiera panel z dużym kodem QR do zeskanowania aparatem telefonu oraz możliwością skopiowania hasła.', 'Opens a panel with a large QR code for a phone camera and a button to copy the password.'],
        },
        'wifi:settings': {
            title: ['Ustawienia Wi-Fi', 'Wi-Fi settings'],
            body: ['Pozwala zmienić nazwę lub hasło sieci. Pamiętaj, że po zapisaniu wszystkie urządzenia trzeba połączyć ponownie.', 'Lets you change the network name or password. After saving, reconnect your devices to Wi-Fi.'],
        },
        'diagnose:internet': {
            title: ['Sprawdź internet', 'Check the internet'],
            body: ['Testuje kabel od operatora, przydzielone połączenie i odpowiedź internetu. Na końcu podaje prostą przyczynę i radę.', 'Tests the provider cable, connection and internet response, then explains the likely cause and next step.'],
        },
        'diagnose:site': {
            title: ['Nie działa jedna strona', 'One website does not work'],
            body: ['Sprawdza, czy stronę blokuje lista filtrów, harmonogram albo ręczna reguła. Jeśli tak, zobaczysz przycisk zdjęcia blokady.', 'Checks whether a filter list, schedule or custom rule blocks the site, and offers a button to allow it.'],
        },
        'diagnose:device': {
            title: ['Nie działa jedno urządzenie', 'One device does not work'],
            body: ['Sprawdza, czy sprzęt jest w sieci, czy nie czeka na zatwierdzenie, czy nie ma słabego sygnału i czy nie działa pauza.', 'Checks whether the device is online, awaiting approval, has a weak signal or is paused.'],
        },
        'people:add-device': {
            title: ['Dodaj urządzenie', 'Add device'],
            body: ['Pokazuje nowe urządzenia czekające w kwarantannie. Wystarczy połączyć sprzęt z Wi-Fi, a sam się tu pojawi do zatwierdzenia.', 'Lists new devices waiting in quarantine. Connect hardware to Wi-Fi and it appears here for approval.'],
        },
        'people:add-person': {
            title: ['Dodaj domownika', 'Add person'],
            body: ['Tworzy profil dziecka, dorosłego albo osoby wspieranej. Dla dziecka może od razu włączyć ciszę nocną.', 'Creates a profile for a child, adult or assisted person. For a child, it can enable bedtime hours right away.'],
        },
        'people:move-zone': {
            title: ['Przenieś do strefy', 'Move to zone'],
            body: ['Zmienia grupę bezpieczeństwa urządzenia — np. odizolowuje telewizor lub kamerę od Twoich komputerów.', 'Changes a device’s security group — e.g. isolates a TV or camera from your computers.'],
        },
        'people:board': {
            title: ['Tablica stref', 'Zone board'],
            body: ['Otwiera pełny widok wszystkich stref z urządzeniami obok siebie. Łatwo porównasz, co gdzie należy.', 'Opens the full board showing all zones and their devices side by side.'],
        },
        'safety:banking': {
            title: ['Tarcza bankowości', 'Banking shield'],
            body: ['Gdy ktoś otworzy stronę banku, automatycznie blokuje zdalne sterowanie (AnyDesk, TeamViewer) tylko na urządzeniach tej osoby.', 'When someone opens their bank, blocks remote control tools (AnyDesk, TeamViewer) on that person’s devices only.'],
        },
        'safety:stats': {
            title: ['Pełne statystyki', 'Full statistics'],
            body: ['Otwiera szczegółowe wykresy blokad, listę zatrzymanych stron, stan routera i dziennik zdarzeń.', 'Opens detailed block charts, top blocked sites, router health and the activity log.'],
        },

        'router:updates': {
            title: ['Aktualizacje', 'Updates'],
            body: ['Sprawdza dostępność nowej wersji systemu i pozwala ją zainstalować lub cofnąć. Internet wraca po kilku minutach.', 'Checks for a new system release and lets you install or roll it back. Internet returns in a few minutes.'],
        },
        'router:backup': {
            title: ['Kopia zapasowa', 'Backup'],
            body: ['Pokazuje, kiedy ostatnio zapisano ustawienia routera, i pozwala utworzyć nową kopię bezpieczeństwa.', 'Shows when settings were last saved and lets you create a fresh backup.'],
        },
        'router:wifi-settings': {
            title: ['Nazwa i hasło Wi-Fi', 'Wi-Fi name & password'],
            body: ['Zmienisz tu nazwę domowej sieci i hasło. Otwiera się z boku — zapis dopiero po Twoim kliknięciu.', 'Change your home network name and password. Opens at the side and saves only when you confirm.'],
        },
        'router:power': {
            title: ['Zasilanie routera', 'Router power'],
            body: ['Restart routera, odświeżenie samego panelu albo bezpieczne wyłączenie. Każda akcja pyta o potwierdzenie.', 'Restart the router, restart only the panel or shut down safely. Every action asks to confirm first.'],
        },
        'router:phone-notifications': {
            title: ['Powiadomienia na telefonie', 'Phone notifications'],
            body: ['Włącza alerty o nowych urządzeniach i prośbach dzieci na telefonie, z którego otwierasz tę stronę.', 'Turns on alerts for new devices and child requests on the phone you use to open this page.'],
        },
        'router:language': {
            title: ['Język panelu', 'Panel language'],
            body: ['Pozwala przełączyć język interfejsu między polskim a angielskim.', 'Lets you switch the interface language between Polish and English.'],
        },
        'router:assistant': {
            title: ['Asystent AI', 'AI assistant'],
            body: ['Włącza rozszerzone rozmowy z kameleonem. Działa lokalnie na routerze; bez niego kameleon odpowiada z gotowej bazy tematów.', 'Enables fuller conversations with the chameleon locally on the router. Without it, built-in topics still work.'],
        },
        'router:printer': {
            title: ['Drukarka', 'Printer'],
            body: ['Pozwala udostępnić odizolowaną drukarkę wybranym domownikom lub urządzeniom bez otwierania całej sieci.', 'Lets you share an isolated printer with chosen household members or devices safely.'],
        },
        'router:casting': {
            title: ['Telewizor i Chromecast', 'TV & Chromecast'],
            body: ['Pozwala telefonom znajdować telewizor lub głośnik i przesyłać na nie obraz nawet wtedy, gdy są w różnych strefach.', 'Lets phones discover TVs or speakers and cast to them across different security zones.'],
        },
        'router:cameras': {
            title: ['Kamery', 'Cameras'],
            body: ['Wskazuje kamery i rejestrator, utrzymując je oddzielone od prywatnych komputerów i internetu.', 'Chooses cameras and recorder while keeping them isolated from private PCs and the internet.'],
        },
        'router:provider': {
            title: ['Dostawca internetu', 'Internet provider'],
            body: ['Ustawienia potrzebne tylko wtedy, gdy operator wymaga loginu i hasła lub gdy chcesz podłączyć zapasowy internet.', 'Settings needed only if your provider requires a login and password or you use a backup connection.'],
        },
        'router:remote-access': {
            title: ['Dostęp spoza domu', 'Access from outside'],
            body: ['Pozwala bezpiecznie połączyć się z domową siecią z telefonu lub laptopa na wyjeździe bez otwierania portów.', 'Connect securely to your home network from a phone or laptop while away without opening ports.'],
        },
        'router:admin-keys': {
            title: ['Klucze administratora', 'Administrator keys'],
            body: ['Dodaj klucz dostępu na drugim urządzeniu, aby zgubienie telefonu nie odcięło Cię od ustawień routera.', 'Add a passkey on a second device so a lost phone never locks you out of router settings.'],
        },
        'router:recovery': {
            title: ['Odzyskiwanie dostępu', 'Recovering access'],
            body: ['Pozwala utworzyć frazę odzyskiwania do przechowania poza siecią na wypadek utraty wszystkich kluczy.', 'Create a recovery phrase to store offline in case you lose all your passkeys.'],
        },
        'router:browser-install': {
            title: ['Przeglądarka GADNET', 'GADNET Browser'],
            body: ['Stosuje zasady domu na komputerze lub telefonie z Androidem także poza domowym Wi-Fi.', 'Applies your home rules on a computer or Android phone even away from home Wi-Fi.'],
        },

        'home:mode-board': {
            title: ['Tablica stref', 'Zone board'],
            body: ['Pokazuje strefy bezpieczeństwa jako kolumny obok siebie. Kliknij nazwę urządzenia, aby otworzyć szczegóły, albo „Zmień”, aby przenieść.', 'Shows security zones as columns side by side. Click a device name for details or Change to move it.'],
        },
        'home:mode-people': {
            title: ['Domownicy', 'People'],
            body: ['Lista osób w domu z szybkim wstrzymaniem internetu na 30 min, 1 godz., do jutra albo do odwołania.', 'List of household members with quick pause options for 30 mins, 1 hour, until tomorrow or until resumed.'],
        },
        'home:mode-devices': {
            title: ['Wszystkie urządzenia', 'All devices'],
            body: ['Wszystkie sprzęty pogrupowane według typu: telefony, komputery, telewizory, kamery i Smart Home.', 'All hardware grouped by type: phones, computers, TVs, cameras and Smart Home.'],
        },
        'home:filter-all': {
            title: ['Filtr: Wszystkie', 'Filter: All'],
            body: ['Pokazuje wszystkie urządzenia — także aktualnie wyłączone i odłączone od sieci.', 'Shows every device, including ones currently turned off or disconnected.'],
        },
        'home:filter-online': {
            title: ['Filtr: W sieci', 'Filter: Online'],
            body: ['Pokazuje tylko urządzenia podłączone do routera w tym momencie.', 'Shows only devices connected to the router right now.'],
        },
        'home:filter-blocked': {
            title: ['Filtr: Zablokowane', 'Filter: Blocked'],
            body: ['Pokazuje urządzenia z ręcznie odciętym dostępem do sieci. Stąd możesz je odblokować jednym kliknięciem.', 'Shows devices manually cut off from the network. You can unblock them here in one click.'],
        },
        'home:filter-quarantine': {
            title: ['Filtr: Kwarantanna', 'Filter: Quarantine'],
            body: ['Nowe lub nieznane urządzenia czekające na Twoją decyzję. Nie mają dostępu do internetu ani domowników.', 'New or unknown devices awaiting your decision. They have no access to the internet or your home.'],
        },
        'home:filter-unassigned': {
            title: ['Filtr: Bez właściciela', 'Filter: No owner'],
            body: ['Urządzenia nieprzypisane do żadnej osoby. Jeśli przypiszesz właściciela, obejmą je jego zasady i cisza nocna.', 'Devices not linked to a person yet. Assigning an owner applies that person’s rules and bedtime.'],
        },
        'zone:trusted': {
            title: ['Strefa domowa', 'Home zone'],
            body: ['Miejsce dla prywatnych telefonów i laptopów rodziny. Mają pełny dostęp do internetu i wybranych domowych sprzętów.', 'For private family phones and laptops. Full internet access and access to approved home devices.'],
        },
        'zone:iot': {
            title: ['Strefa: Smart Home i Kamery', 'Zone: Smart Home & Cameras'],
            body: ['Telewizory, kamery, gniazdka i czujniki. Mają internet, ale nie mogą zaglądać do komputerów i telefonów rodziny.', 'TVs, cameras, plugs and sensors. They reach the internet but cannot peek into family computers or phones.'],
        },
        'zone:guest': {
            title: ['Strefa: Sieć dla Gości', 'Zone: Guest Network'],
            body: ['Dostęp wyłącznie do internetu. Goście nie widzą Twoich komputerów, dysków NAS ani prywatnych urządzeń.', 'Internet only. Guests cannot see your computers, NAS drives or private devices.'],
        },
        'zone:quarantine': {
            title: ['Strefa: Kwarantanna', 'Zone: Quarantine'],
            body: ['Poczekalnia dla nowych lub nieznanych urządzeń. Zanim przeniesiesz sprzęt, jest odcięty od sieci.', 'Waiting room for new or unknown devices. Hardware stays cut off until you approve or move it.'],
        },
        'zone:system': {
            title: ['Strefy systemowe', 'System zones'],
            body: ['Techniczne strefy do izolacji i administracji. Na co dzień są zwinięte i nie musisz w nich nic zmieniać.', 'Technical isolation and admin zones. They stay folded away and rarely need changes.'],
        },
        'device:card': {
            title: ['Urządzenie', 'Device'],
            body: ['Kliknij nazwę, aby zmienić właściciela, strefę lub zobaczyć historię połączeń. Przycisk „Zmień” szybko przenosi do innej strefy.', 'Click the name to edit owner, zone or history. Press Change to quickly move it to another zone.'],
        },
        'device:move': {
            title: ['Zmień strefę urządzenia', 'Change device zone'],
            body: ['Pozwala przenieść sprzęt do innej strefy lub zablokować mu dostęp. Po przeniesieniu możesz od razu kliknąć „Cofnij”.', 'Move this device to another zone or block its access. After moving, you can press Undo right away.'],
        },
        'device:block': {
            title: ['Zablokuj urządzenie', 'Block device'],
            body: ['Od razu odcina temu urządzeniu dostęp do internetu i sieci domowej. Blokadę zdejmiesz w tym samym miejscu.', 'Immediately cuts this device off from the internet and home network. Undo it in the same place.'],
        },
        'device:unblock': {
            title: ['Odblokuj urządzenie', 'Unblock device'],
            body: ['Przywraca urządzeniu dostęp do jego poprzedniej strefy i internetu.', 'Restores the device to its previous zone and internet access.'],
        },
        'person:card': {
            title: ['Profil domownika', 'Household member'],
            body: ['Kliknij „Profil”, aby przypisać urządzenia tej osoby, zmienić rolę lub pokazać jej kod do logowania.', 'Click Profile to assign devices, change role or show a sign-in code.'],
        },
        'person:pause': {
            title: ['Wstrzymaj internet osobie', 'Pause person’s internet'],
            body: ['Otwiera wybór czasu pauzy (np. 30 min lub 1 godz.). Zatrzymuje internet na wszystkich urządzeniach tej osoby.', 'Opens pause durations (e.g. 30 mins or 1 hour). Pauses internet on all of this person’s devices.'],
        },
        'person:resume': {
            title: ['Wznów internet', 'Resume internet'],
            body: ['Natychmiast przywraca internet na wszystkich urządzeniach tej osoby.', 'Restores internet on all of this person’s devices right away.'],
        },
        'person:profile': {
            title: ['Profil osoby', 'Person profile'],
            body: ['Otwiera ustawienia osoby z boku: listę jej urządzeń, harmonogramy, rolę i dostęp do logowania.', 'Opens this person’s settings at the side: devices, schedules, role and sign-in access.'],
        },

        'rules:recipes': {
            title: ['Gotowe scenariusze', 'Ready scenarios'],
            body: ['Najprostszy sposób na nową zasadę. Wybierz sytuację (np. cisza nocna), a kreator poprowadzi Cię przez 2 krótkie kroki.', 'The easiest way to add a rule. Pick a scenario (e.g. bedtime) and finish in 2 short steps.'],
        },
        'recipe:night_quiet': {
            title: ['Cisza nocna', 'Bedtime quiet hours'],
            body: ['Automatycznie wyłącza internet wybranej osobie w nocy (domyślnie 21:30–06:30). W razie potrzeby dodasz „+30 min dziś”.', 'Turns internet off overnight (21:30–06:30 by default) for the chosen person. You can add "+30m today" anytime.'],
        },
        'recipe:study_mode': {
            title: ['Tryb nauki', 'Study mode'],
            body: ['Zostawia tylko strony z listy do nauki. Kliknij, aby ją zobaczyć. Reszta stron czeka, aż go wyłączysz.', 'Allows only the websites on the learning list until you turn it off.'],
        },
        'recipe:family_break': {
            title: ['Przerwa rodzinna', 'Family break'],
            body: ['Chwilowo wstrzymuje internet wybranej osobie lub strefie — idealne na obiad albo wspólny wieczór.', 'Temporarily pauses internet for a chosen person or zone — great for dinner or family time.'],
        },
        'recipe:smart_home_safe': {
            title: ['Bezpieczny Smart Home', 'Safe Smart Home'],
            body: ['Ogranicza urządzenia IoT i kamery tak, aby łączyły się wyłącznie z wybranymi przez Ciebie usługami.', 'Limits IoT devices and cameras so they only reach services you choose.'],
        },
        'recipe:custom_rule': {
            title: ['Własna zasada dostępu', 'Custom access rule'],
            body: ['Pozwala samodzielnie wybrać osobę, strefę lub urządzenie, godziny i rodzaj blokady.', 'Lets you choose the person, zone or device, hours and blocking mode yourself.'],
        },
        'rules:quick-site': {
            title: ['Zablokuj konkretną stronę', 'Block a specific site'],
            body: ['Wpisz adres (np. tiktok.com) i wybierz zakres: cały dom, osobę albo strefę. Blokada działa od razu.', 'Enter an address (e.g. tiktok.com) and pick the scope: whole home, person or zone. Works at once.'],
        },
        'rules:cat-scope': {
            title: ['Dla kogo działają przełączniki', 'Who the toggles apply to'],
            body: ['Najpierw wybierz cały dom, konkretną osobę albo strefę. Przełączniki poniżej zmienią się wyłącznie dla tego wyboru.', 'Pick whole home, one person or a zone first. The switches below apply only to that choice.'],
        },
        'cat:social': {
            title: ['Media społecznościowe', 'Social media'],
            body: ['Blokuje m.in. TikToka, Instagrama, Facebooka, Snapchata, X i Reddita dla wybranego zakresu.', 'Blocks TikTok, Instagram, Facebook, Snapchat, X, Reddit and more for the chosen scope.'],
        },
        'cat:ads': {
            title: ['Reklamy i śledzenie', 'Ads & trackers'],
            body: ['Ukrywa reklamy i śledzenie na stronach oraz w aplikacjach. Nie usuwa reklam wbudowanych w środek filmów na YouTube.', 'Blocks ads and trackers on websites and apps. Cannot remove ads embedded inside YouTube videos.'],
        },
        'cat:adult': {
            title: ['Treści dla dorosłych (18+)', 'Adult content (18+)'],
            body: ['Blokuje znane strony pornograficzne i dla dorosłych dla wybranego zakresu.', 'Blocks known adult websites for the chosen scope.'],
        },
        'cat:gambling': {
            title: ['Hazard i zakłady', 'Gambling & betting'],
            body: ['Blokuje kasyna internetowe i serwisy bukmacherskie dla wybranego zakresu.', 'Blocks online casinos and betting websites for the chosen scope.'],
        },
        'cat:malware': {
            title: ['Wirusy i phishing', 'Malware & phishing'],
            body: ['Chroni przed fałszywymi stronami banków i SMS-ów (listy CERT Polska i KADhosts). Warto mieć włączone dla całego domu.', 'Blocks fake bank and scam links (CERT Polska and KADhosts lists). Recommended for the whole home.'],
        },
        'rules:shields': {
            title: ['Ochrona przed oszustwami', 'Anti-scam shields'],
            body: ['Włącz osobno dla każdej osoby. Gdy otworzy bank, router zatrzyma zdalny pulpit tylko na jej urządzeniach.', 'Toggle for each person separately. When they open a bank, remote control stops on their devices only.'],
        },
        'rules:safe-search': {
            title: ['Bezpieczne wyszukiwanie i YouTube', 'Safe search & YouTube'],
            body: ['Ukrywa treści dla dorosłych w wyszukiwarkach i włącza tryb ograniczony YouTube dla wybranych osób lub urządzeń.', 'Hides adult search results and turns on YouTube Restricted Mode for chosen people or devices.'],
        },
        'rules:ai-access': {
            title: ['ChatGPT i usługi AI', 'ChatGPT & AI services'],
            body: ['Pozwala zdecydować, kto i na jakich urządzeniach może korzystać z narzędzi AI.', 'Lets you decide who may use AI tools and on which devices.'],
        },
        'rules:active-policies': {
            title: ['Aktywne polityki dostępu', 'Active access policies'],
            body: ['Lista wszystkich ciszy nocnych, trybów nauki i harmonogramów. Tu możesz je chwilowo wyłączyć, edytować lub usunąć.', 'All bedtimes, study modes and schedules. Temporarily toggle, edit or remove them here.'],
        },
        'rules:custom-sites': {
            title: ['Ręcznie dodane strony', 'Custom website rules'],
            body: ['Twoje własne blokady i wyjątki (dozwolone strony). Kliknij „Usuń”, aby cofnąć pojedynczą regułę.', 'Your own blocks and allowed exceptions. Press Remove to undo any single rule.'],
        },

        'stats:traffic': {
            title: ['Zablokowane zagrożenia i ruch', 'Blocked threats & traffic'],
            body: ['Pokazuje, ile niechcianych połączeń router zatrzymał w każdej godzinie ostatnich 24h na tle ogólnego ruchu.', 'Shows how many unwanted connections the router stopped per hour over the last 24 hours.'],
        },
        'stats:categories': {
            title: ['Dlaczego strony były blokowane', 'Why websites were blocked'],
            body: ['Pokazuje powody blokad i listę, która je spowodowała. Najczęściej są to reklamy i śledzenie, bo strony łączą się z nimi same.', 'Shows why connections were blocked and by which list. Mostly ads and trackers, because websites contact them on their own.'],
        },
        'stats:internet-use': {
            title: ['Kto używa najwięcej internetu', 'Who uses the internet most'],
            body: ['Pokazuje urządzenia, które w ostatniej dobie pobrały i wysłały najwięcej danych. Filmy, gry i kopie zdjęć zużywają najwięcej.', 'Shows the devices that moved the most data in the last day. Films, games and photo backups use the most.'],
        },
        'stats:ai-use': {
            title: ['Z jakiej AI korzysta dom', 'AI used at home'],
            body: ['Pokazuje, z których usług AI korzystają domowe urządzenia i czy coś zostało zablokowane.', 'Shows which AI services your devices use and whether anything was blocked.'],
        },
        'stats:top-domains': {
            title: ['Najczęściej zatrzymywane strony', 'Top blocked domains'],
            body: ['Strony, które najczęściej próbowały się połączyć. Jeśli jakaś znana strona przestała działać, dodaj dla niej wyjątek.', 'Addresses blocked most often today. If a known site broke, allow it as an exception.'],
        },
        'stats:unblock-domain': {
            title: ['Odblokuj (wyjątek dla całego domu)', 'Allow (whole-home exception)'],
            body: ['Pozwoli wszystkim w domu otwierać tę stronę, nawet jeśli jest na liście blokad. Użyj tylko wtedy, gdy jej ufasz.', 'Lets everyone at home open this site even if blocked by a list. Use only if you trust it.'],
        },
        'stats:health': {
            title: ['Kondycja routera', 'Router health'],
            body: ['Temperatura, obciążenie i stan usług routera. Jeśli się grzeje, odsuń go od innych urządzeń i nie zakrywaj.', 'Router temperature, load and services. If it runs warm, uncover it and keep it clear of other gear.'],
        },
        'stats:audit': {
            title: ['Historia zdarzeń', 'Activity log'],
            body: ['Lista ważnych zmian i alertów z domu. Przy każdej jest proste wyjaśnienie, a „Szczegóły” otwierają ten sam wpis w pełnym dzienniku.', 'Recent important changes and alerts at home. Each has a plain explanation, and Details opens the same entry in the full log.'],
        },
    };

    Object.assign(UI_HINTS, {
        'stage:back': {
            title: ['Wróć', 'Back'],
            body: ['Zamyka ten temat i wraca do powitania kameleona.', 'Closes this topic and returns to the chameleon’s welcome.'],
            todo: ['Kliknij, aby wybrać inny temat z listy po lewej.', 'Click to pick another topic from the list on the left.'],
            how: ['Nic, co tu ustawiłeś, nie zostaje cofnięte.', 'Nothing you set here is undone.'],
        },
        'status:headline': {
            title: ['Stan Twojej sieci', 'Your network status'],
            body: ['Jedno zdanie o tym, co teraz najważniejsze: wszystko działa, coś czeka na Twoją decyzję albo jest problem.', 'One sentence on what matters now: all is well, something needs your decision, or there is a problem.'],
            todo: ['Gdy coś wymaga uwagi, kliknij link ze strzałką pod tytułem.', 'When something needs attention, click the arrow link below the title.'],
            how: ['Liczba zatrzymanych prób dotyczy ostatnich 24 godzin. Napis zmienia się sam, gdy router zgłosi zmianę.', 'The blocked count covers the last 24 hours. The line updates itself when the router reports a change.'],
        },
        'status:dot': {
            title: ['Kolor kropki', 'Status dot colour'],
            body: ['Zielona: wszystko działa. Pomarańczowa: coś czeka na decyzję albo trwa sprawdzanie. Czerwona: brak internetu lub zagrożenie.', 'Green: all is well. Orange: something awaits a decision or a check is running. Red: no internet or a threat.'],
            todo: ['Przy pomarańczowej lub czerwonej przeczytaj powód pod tytułem.', 'On orange or red, read the reason below the title.'],
            how: ['Kameleon zmienia kolor razem z kropką.', 'The chameleon changes colour together with the dot.'],
        },
        'status:badge': {
            title: ['Poziom stanu', 'Status level'],
            body: ['Krótka ocena: „Wszystko w porządku”, „Nowe powiadomienie”, „Wymaga uwagi” albo „Zagrożenie lub awaria”.', 'A short verdict: “All is well”, “New notification”, “Needs attention” or “Threat or failure”.'],
            todo: ['Przy „Wszystko w porządku” nie musisz nic robić.', 'With “All is well” there is nothing to do.'],
            how: ['Ten sam poziom ustawia kolor kropki i kameleona.', 'The same level sets the colour of the dot and the chameleon.'],
        },
        'status:reason': {
            title: ['Powód i co zrobić', 'Reason and what to do'],
            body: ['Każdy powód to jedna sprawa, która wpływa na stan sieci.', 'Each reason is one matter that affects the network status.'],
            todo: ['Kliknij link ze strzałką, a przejdziesz prosto tam, gdzie to załatwisz.', 'Click the arrow link to go straight to where you can sort it out.'],
            how: ['Powód znika sam, gdy sprawa zostanie załatwiona.', 'The reason disappears by itself once the matter is dealt with.'],
        },
        'status:more': {
            title: ['Więcej powodów', 'More reasons'],
            body: ['Na początku widać trzy pierwsze powody.', 'The first three reasons are shown at first.'],
            todo: ['Kliknij, aby zobaczyć wszystkie.', 'Click to see them all.'],
            how: ['Najważniejsze są na początku listy.', 'The most important ones come first.'],
        },
        'status:freshness': {
            title: ['Czas odczytu', 'Time of reading'],
            body: ['Godzina, o której panel ostatnio pobrał dane z routera.', 'When the panel last fetched data from the router.'],
            todo: ['Jeśli godzina wygląda na starą, kliknij odświeżanie w górnym pasku.', 'If the time looks old, click refresh in the top bar.'],
            how: ['„Część danych niedostępna” znaczy, że jedna z usług routera nie odpowiedziała. Reszta danych jest aktualna.', '“Partial data” means one router service did not answer. The rest is current.'],
        },

        'mascot:stand': {
            title: ['Kameleon', 'The chameleon'],
            body: ['Twój przewodnik po panelu. Mówi, co dzieje się w sieci, i objaśnia przyciski.', 'Your guide to the panel. It says what is happening on the network and explains the buttons.'],
            todo: ['Kliknij go, aby zobaczyć następną wiadomość. Pytanie możesz wpisać w dymku.', 'Click it for the next message. You can type a question in the bubble.'],
            how: ['Kolor: zielony – spokój, turkusowy – nowość, pomarańczowy – decyzja, czerwony – alarm.', 'Colour: green – calm, turquoise – news, orange – a decision, red – an alarm.'],
        },
        'mascot:perch': {
            title: ['Kameleon przy temacie', 'The chameleon on a topic'],
            body: ['Gdy temat jest otwarty, kameleon siedzi na karcie i podpowiada w dymku obok.', 'With a topic open, the chameleon sits on the card and gives tips in the bubble beside it.'],
            todo: ['Kliknij go, aby zapytać o ten temat.', 'Click it to ask about this topic.'],
            how: ['Najedź na przycisk albo przytrzymaj go palcem, a kameleon powie, co ten przycisk robi.', 'Point at a button or hold your finger on it, and the chameleon says what it does.'],
        },
        'mascot:hints-toggle': {
            title: ['Podpowiedzi przy przyciskach', 'Tips on buttons'],
            body: ['Włącza lub wyłącza objaśnienia, które kameleon pokazuje, gdy wskażesz przycisk.', 'Turns on or off the explanations the chameleon shows when you point at a button.'],
            todo: ['Wyłącz, gdy znasz już panel i podpowiedzi Ci przeszkadzają.', 'Turn off once you know the panel and the tips get in the way.'],
            how: ['Wybór zapamiętuje ta przeglądarka. Wiadomości o stanie sieci zostają.', 'This browser remembers the choice. Network status messages stay.'],
        },
        'mascot:pager': {
            title: ['Kolejne wskazówki', 'More tips'],
            body: ['Strzałki przewijają wskazówki do tego, co widzisz na ekranie.', 'The arrows move through tips about what is on the screen.'],
            todo: ['Kliknij →, aby zobaczyć następną wskazówkę, albo ←, aby wrócić.', 'Click → for the next tip or ← to go back.'],
            how: ['Licznik, np. „2 / 5”, mówi, która to wskazówka i ile ich jest.', 'The counter, e.g. “2 / 5”, shows which tip this is and how many there are.'],
        },
        'mascot:auto': {
            title: ['Samo przewijanie', 'Automatic scrolling'],
            body: ['Wiadomości kameleona mogą zmieniać się same co 12 sekund.', 'The chameleon’s messages can change by themselves every 12 seconds.'],
            todo: ['„Pauza” zatrzymuje przewijanie, „Auto” je wznawia.', '“Pause” stops scrolling, “Auto” resumes it.'],
            how: ['Gdy wskażesz dymek kursorem, przewijanie czeka, aż skończysz czytać.', 'While you point at the bubble, scrolling waits until you finish reading.'],
        },
        'mascot:ask': {
            title: ['Zapytaj kameleona', 'Ask the chameleon'],
            body: ['Wpisz pytanie zwykłymi słowami, np. „jak zablokować TikToka” albo „nie działa internet”.', 'Type a question in plain words, e.g. “how do I block TikTok” or “the internet is down”.'],
            todo: ['Napisz pytanie i naciśnij Enter.', 'Write the question and press Enter.'],
            how: ['Kameleon odpowiada z gotowej bazy tematów. Asystent AI, jeśli go włączysz, odpowiada szerzej.', 'The chameleon answers from built-in topics. The AI assistant, if turned on, answers more fully.'],
        },

        'decision:approve': {
            title: ['Wpuść do strefy domowej', 'Allow into the home zone'],
            body: ['Urządzenie dostanie internet i dostęp do domowych sprzętów, tak jak telefony i laptopy rodziny.', 'The device gets internet and access to home equipment, like the family’s phones and laptops.'],
            todo: ['Wybierz, gdy rozpoznajesz urządzenie i należy do kogoś z domu.', 'Choose this when you recognise the device and it belongs to someone at home.'],
            how: ['Strefę zmienisz później w „Dom i Strefy” przyciskiem „Zmień”.', 'You can change the zone later in “Home & Zones” with the Change button.'],
        },
        'decision:guests': {
            title: ['Do Gości', 'To Guests'],
            body: ['Urządzenie dostanie sam internet. Nie zobaczy Twoich komputerów, telefonów ani dysków.', 'The device gets internet only. It cannot see your computers, phones or drives.'],
            todo: ['Wybierz dla telefonu gościa albo sprzętu, któremu nie ufasz w pełni.', 'Choose this for a guest’s phone or equipment you do not fully trust.'],
            how: ['Strefę zmienisz później w „Dom i Strefy” przyciskiem „Zmień”.', 'You can change the zone later in “Home & Zones” with the Change button.'],
        },
        'decision:block': {
            title: ['Zablokuj urządzenie', 'Block the device'],
            body: ['Odcina urządzenie od internetu i od sieci domowej.', 'Cuts the device off from the internet and the home network.'],
            todo: ['Wybierz, gdy nie wiesz, czyje to urządzenie.', 'Choose this when you do not know whose device it is.'],
            how: ['To bezpieczny wybór: odblokujesz je w „Dom i Strefy”, filtr „Zablokowane”.', 'A safe choice: unblock it in “Home & Zones”, filter “Blocked”.'],
        },
        'decision:allow-1h': {
            title: ['Zezwól na godzinę', 'Allow for an hour'],
            body: ['Domownik prosi o odblokowanie strony. Ta zgoda działa przez 60 minut.', 'A household member asks to unblock a website. This permission lasts 60 minutes.'],
            todo: ['Wybierz, gdy strona jest potrzebna teraz, np. do lekcji.', 'Choose this when the site is needed now, e.g. for homework.'],
            how: ['Po godzinie strona sama wraca do blokady.', 'After an hour the site is blocked again by itself.'],
        },
        'decision:allow-always': {
            title: ['Zezwól na stałe', 'Allow always'],
            body: ['Odblokowuje stronę, o którą prosi domownik, bez limitu czasu.', 'Unblocks the website the household member asked for, with no time limit.'],
            todo: ['Wybierz tylko dla strony, której ufasz.', 'Choose this only for a website you trust.'],
            how: ['Zgoda działa, dopóki jej nie cofniesz.', 'The permission stays until you withdraw it.'],
        },
        'decision:deny': {
            title: ['Odrzuć prośbę', 'Deny the request'],
            body: ['Strona zostaje zablokowana, a prośba znika z listy.', 'The website stays blocked and the request leaves the list.'],
            todo: ['Wybierz, gdy nie chcesz odblokować tej strony.', 'Choose this when you do not want to unblock the site.'],
            how: ['Domownik może później wysłać nową prośbę.', 'The household member can send a new request later.'],
        },
        'decision:details': {
            title: ['Szczegóły sprawy', 'Details'],
            body: ['Otwiera z boku pełny opis: co to za urządzenie albo kto prosi i o jaką stronę.', 'Opens the full description at the side: which device it is, or who asks for which website.'],
            todo: ['Zajrzyj tu, gdy nie wiesz, co wybrać.', 'Look here when you are not sure what to choose.'],
            how: ['Samo otwarcie szczegółów niczego nie zmienia.', 'Opening the details changes nothing.'],
        },

        'map:filter-online': {
            title: ['Tylko w sieci', 'Online only'],
            body: ['Pokazuje urządzenia, które są teraz połączone z routerem.', 'Shows the devices connected to the router right now.'],
            todo: ['Liczba w nawiasie mówi, ile ich jest.', 'The number in brackets says how many there are.'],
            how: ['Filtr zmienia tylko widok, nie urządzenia.', 'The filter changes only the view, not the devices.'],
        },
        'map:filter-all': {
            title: ['Wszystkie urządzenia', 'All devices'],
            body: ['Pokazuje też urządzenia wyłączone i takie, których router dawno nie widział.', 'Also shows devices that are turned off or have not been seen for a while.'],
            todo: ['Użyj, gdy szukasz sprzętu, który jest teraz wyłączony.', 'Use it when looking for equipment that is off now.'],
            how: ['Filtr zmienia tylko widok, nie urządzenia.', 'The filter changes only the view, not the devices.'],
        },
        'map:legend': {
            title: ['Kolory kropek', 'Dot colours'],
            body: ['Zielona: działa. Szara: wyłączone. Czerwona: zablokowane, czeka na zgodę albo jego właściciel ma pauzę.', 'Green: working. Grey: off. Red: blocked, awaiting approval, or its owner is paused.'],
            todo: ['Kliknij urządzenie z czerwoną kropką, aby zobaczyć powód.', 'Click a device with a red dot to see why.'],
            how: ['Kolory odświeżają się razem z danymi z routera.', 'The colours update together with the router’s data.'],
        },
        'map:router': {
            title: ['Router GADNET', 'GADNET router'],
            body: ['Środek Twojej sieci. Kropka pokazuje, czy jest internet i czy usługi routera działają.', 'The centre of your network. The dot shows whether there is internet and the router’s services work.'],
            todo: ['Kliknij, aby otworzyć Statystyki ze stanem routera.', 'Click to open Statistics with the router’s health.'],
            how: ['Napis „brak internetu” albo „sprawdź usługę” pojawia się tylko przy problemie.', '“Internet offline” or “check a service” appears only when there is a problem.'],
        },
        'map:device': {
            title: ['Urządzenie', 'Device'],
            body: ['Jedno urządzenie w swojej strefie.', 'One device in its zone.'],
            todo: ['Kliknij, aby zobaczyć szczegóły albo zmienić nazwę, właściciela lub strefę.', 'Click to see details or change its name, owner or zone.'],
            how: ['Zmiana strefy działa od razu i można ją cofnąć.', 'A zone change applies at once and can be undone.'],
        },
        'map:owner': {
            title: ['Właściciel urządzenia', 'Device owner'],
            body: ['Osoba, do której należy urządzenie. Jej zasady, np. cisza nocna, obejmują ten sprzęt.', 'The person the device belongs to. Their rules, e.g. bedtime, cover this device.'],
            todo: ['Kliknij, aby otworzyć profil tej osoby.', 'Click to open this person’s profile.'],
            how: ['Przekreślone imię znaczy, że ta osoba ma teraz wstrzymany internet.', 'A crossed-out name means this person’s internet is paused now.'],
        },

        'control:site-input': {
            title: ['Adres strony', 'Website address'],
            body: ['Wpisz samą nazwę strony, np. tiktok.com. „https://” i „www” nie są potrzebne.', 'Type just the site name, e.g. tiktok.com. “https://” and “www” are not needed.'],
            todo: ['Potem wybierz obok, kogo dotyczy blokada, i kliknij „Zablokuj”.', 'Then choose who it applies to next to it and click Block.'],
            how: ['Blokada działa od razu i trafia na listę w Zasadach.', 'The block applies at once and appears in the list in Rules.'],
        },
        'control:scope': {
            title: ['Dla kogo', 'Who it applies to'],
            body: ['Cały dom, jedna osoba (wszystkie jej urządzenia), jedno urządzenie albo cała strefa.', 'The whole home, one person (all their devices), one device or a whole zone.'],
            todo: ['Wybierz najwęższy zakres, który wystarczy.', 'Choose the narrowest scope that does the job.'],
            how: ['Zasada osoby obejmie też urządzenie, które przypiszesz jej później.', 'A person’s rule also covers a device you assign to them later.'],
        },

        'wifi:setup': {
            title: ['Skonfiguruj Wi-Fi', 'Set up Wi-Fi'],
            body: ['Router nadal nadaje tymczasową sieć instalacyjną. Ustaw nazwę i hasło domowego Wi-Fi.', 'The router still broadcasts the temporary setup network. Set the home Wi-Fi name and password.'],
            todo: ['Kliknij, wpisz nazwę i hasło, a potem zapisz.', 'Click, enter a name and password, then save.'],
            how: ['Po zapisaniu połącz urządzenia z nową siecią.', 'After saving, connect your devices to the new network.'],
        },
        'wifi:network': {
            title: ['Sieć Wi-Fi', 'Wi-Fi network'],
            body: ['Nazwa sieci, czy działa i ile urządzeń jest teraz z nią połączonych.', 'The network name, whether it is on and how many devices are connected now.'],
            todo: ['Kliknij „Pokaż kod QR i hasło”, aby kogoś podłączyć.', 'Click “Show QR & password” to connect someone.'],
            how: ['Każda sieć ma własne hasło i własny kod QR.', 'Each network has its own password and QR code.'],
        },

        'diagnose:site-target': {
            title: ['Na czym nie działa', 'Where it fails'],
            body: ['Wybierz osobę albo urządzenie, na którym strona się nie otwiera.', 'Choose the person or device on which the website does not open.'],
            todo: ['Potem wpisz adres strony i kliknij „Sprawdź”.', 'Then type the website and click Check.'],
            how: ['Blokady mogą być różne dla różnych osób, dlatego to ważne.', 'Blocks can differ between people, so this matters.'],
        },
        'diagnose:site-input': {
            title: ['Adres strony', 'Website address'],
            body: ['Wpisz stronę, która się nie otwiera, np. youtube.com.', 'Type the website that does not open, e.g. youtube.com.'],
            todo: ['Kliknij „Sprawdź”, a powiem, czy coś ją blokuje.', 'Click Check and I will say whether something blocks it.'],
            how: ['Sprawdzam listy filtrów, harmonogramy, pauzy i Twoje własne reguły. Niczego nie zmieniam.', 'I check filter lists, schedules, pauses and your own rules. Nothing is changed.'],
        },
        'diagnose:device-pick': {
            title: ['Które urządzenie', 'Which device'],
            body: ['Wybierz z listy urządzenie, które nie ma internetu.', 'Choose the device that has no internet.'],
            todo: ['Po wyborze od razu zobaczysz wynik i podpowiedź.', 'After choosing, you see the result and a tip right away.'],
            how: ['Sprawdzam, czy jest w sieci, czy czeka na zgodę, czy ma słaby sygnał i czy nie ma pauzy.', 'I check whether it is online, awaiting approval, has a weak signal or is paused.'],
        },
        'diagnose:recheck': {
            title: ['Sprawdź ponownie', 'Check again'],
            body: ['Powtarza test połączenia z internetem.', 'Repeats the internet connection test.'],
            todo: ['Kliknij po poprawieniu kabla albo restarcie modemu.', 'Click after fixing a cable or restarting the modem.'],
            how: ['Test trwa kilka sekund i niczego nie zmienia w ustawieniach.', 'The test takes a few seconds and changes no settings.'],
        },
        'diagnose:check': {
            title: ['Sprawdź', 'Check'],
            body: ['Uruchamia sprawdzanie strony dla wybranej osoby lub urządzenia.', 'Runs the website check for the chosen person or device.'],
            todo: ['Wynik pojawi się pod formularzem po kilku sekundach.', 'The result appears below the form after a few seconds.'],
            how: ['Sprawdzanie niczego nie zmienia.', 'Checking changes nothing.'],
        },
        'diagnose:fix': {
            title: ['Naprawa', 'Fix'],
            body: ['Ten przycisk usuwa przyczynę, którą znalazło sprawdzanie.', 'This button removes the cause the check found.'],
            todo: ['Kliknij, jeśli zgadzasz się z wynikiem powyżej.', 'Click if you agree with the result above.'],
            how: ['Zmiana działa od razu. Cofniesz ją w Zasadach albo w „Dom i Strefy”.', 'The change applies at once. Undo it in Rules or in “Home & Zones”.'],
        },
        'diagnose:blocked-today': {
            title: ['Co dziś zablokował router?', 'What did the router block?'],
            body: ['Pokazuje cztery strony zatrzymywane dziś najczęściej.', 'Shows the four websites blocked most often today.'],
            todo: ['Jeśli jest tam strona, której potrzebujesz, kliknij przy niej „Odblokuj”.', 'If a site you need is there, click Allow next to it.'],
            how: ['Większość to reklamy i śledzenie. Tych nie trzeba odblokowywać.', 'Most are ads and trackers. Those do not need unblocking.'],
        },
        'diagnose:top-traffic': {
            title: ['Kto pobiera najwięcej?', 'Who uses the most?'],
            body: ['Pokazuje cztery adresy, z którymi Twoja sieć wymienia najwięcej danych.', 'Shows the four addresses your network exchanges the most data with.'],
            todo: ['Gdy internet zwalnia, sprawdź, czy to nie duże pobieranie albo film.', 'When the internet slows down, check for a big download or a video.'],
            how: ['Router liczy przesłane dane. Prędkości łącza nie mierzy.', 'The router counts data sent. It does not measure line speed.'],
        },
        'diagnose:allow-domain': {
            title: ['Odblokuj dla całego domu', 'Allow for the whole home'],
            body: ['Dodaje wyjątek: każdy w domu będzie mógł otwierać tę stronę, nawet jeśli jest na liście blokad.', 'Adds an exception: everyone at home can open this site, even if a list blocks it.'],
            todo: ['Użyj tylko dla strony, której ufasz.', 'Use it only for a website you trust.'],
            how: ['Wyjątek usuniesz w Zasadach, na liście „Zablokowane i dozwolone strony”.', 'Remove the exception in Rules, list “Blocked & allowed websites”.'],
        },

        'people:person': {
            title: ['Domownik', 'Household member'],
            body: ['Jedna osoba z domu.', 'One person at home.'],
            todo: ['Kliknij, aby otworzyć profil: urządzenia, pauza, godziny snu.', 'Click to open the profile: devices, pause, bedtime.'],
            how: ['Zasady tej osoby działają na każdym jej urządzeniu.', 'This person’s rules apply to every device of theirs.'],
        },
        'people:counters': {
            title: ['Liczniki', 'Counters'],
            body: ['Ile osób ma profil i ile urządzeń z wszystkich znanych jest teraz w sieci.', 'How many people have a profile and how many of all known devices are online now.'],
            todo: ['Pełna lista jest w zakładce „Dom i Strefy”.', 'The full list is in the “Home & Zones” tab.'],
            how: ['Urządzenie „w sieci” jest teraz połączone z routerem.', 'A device “online” is connected to the router now.'],
        },
        'people:device-details': {
            title: ['Szczegóły urządzenia', 'Device details'],
            body: ['Otwiera z boku kartę urządzenia: nazwę, właściciela, strefę i historię.', 'Opens the device card at the side: name, owner, zone and history.'],
            todo: ['Ustaw tam właściciela, jeśli go brakuje.', 'Set the owner there if it is missing.'],
            how: ['Samo otwarcie karty niczego nie zmienia.', 'Opening the card changes nothing.'],
        },
        'people:all-devices': {
            title: ['Wszystkie urządzenia', 'All devices'],
            body: ['Tutaj widać pierwsze sześć urządzeń.', 'Only the first six devices are shown here.'],
            todo: ['Kliknij, aby otworzyć pełną listę w „Dom i Strefy”.', 'Click to open the full list in “Home & Zones”.'],
            how: ['Na górze listy są urządzenia czekające na zgodę.', 'Devices awaiting approval come first.'],
        },

        'safety:blocked-count': {
            title: ['Zatrzymane próby', 'Blocked attempts'],
            body: ['Ile razy w ciągu 24 godzin router nie pozwolił połączyć się z niechcianą stroną: reklamą, śledzeniem, oszustwem albo stroną zablokowaną przez Ciebie.', 'How often in 24 hours the router stopped a connection to an unwanted site: an ad, a tracker, a scam or a site you blocked.'],
            todo: ['Nic nie musisz robić. To znak, że ochrona działa.', 'Nothing to do. It shows the protection works.'],
            how: ['Router sprawdza każdy adres, zanim urządzenie się z nim połączy.', 'The router checks every address before a device connects to it.'],
        },
        'safety:baseline': {
            title: ['Porównanie z normą', 'Compared with normal'],
            body: ['Czy ostatnie 4 godziny różnią się od średniej z całej doby.', 'Whether the last 4 hours differ from the 24-hour average.'],
            todo: ['„W normie”: nic do zrobienia. Duży wzrost: sprawdź w Statystykach, co jest blokowane.', '“Normal”: nothing to do. A big rise: check in Statistics what is being blocked.'],
            how: ['Wzrost bywa niegroźny, np. po instalacji aplikacji z reklamami.', 'A rise is often harmless, e.g. after installing an app with ads.'],
        },
        'safety:sparkline': {
            title: ['Wykres doby', 'The last 24 hours'],
            body: ['Ile prób router zatrzymał w każdej godzinie ostatniej doby.', 'How many attempts the router blocked in each hour of the last day.'],
            todo: ['Szczyt i stan obecny są podpisane na wykresie.', 'The peak and the current value are labelled on the chart.'],
            how: ['Przerwa w linii oznacza czas, z którego brakuje danych.', 'A gap in the line marks a time with no data.'],
        },
        'safety:choose-people': {
            title: ['Kogo chroni tarcza', 'Who the shield protects'],
            body: ['Otwiera listę domowników, których chroni tarcza bankowości.', 'Opens the list of people the banking shield protects.'],
            todo: ['Włącz tarczę osobom, które korzystają z bankowości, zwłaszcza starszym.', 'Turn the shield on for people who use online banking, especially older ones.'],
            how: ['Działa osobno dla każdej osoby. Pozostałych nie dotyczy.', 'It works for each person separately and does not affect others.'],
        },
        'safety:router-health': {
            title: ['Stan routera', 'Router health'],
            body: ['Czy jest internet i czy wszystkie usługi routera działają.', 'Whether there is internet and all router services work.'],
            todo: ['Przy komunikacie o problemie kliknij „Pełne statystyki”.', 'If a problem is reported, click “Full statistics”.'],
            how: ['Router sam sprawdza swoje usługi i próbuje je naprawić.', 'The router checks its own services and tries to repair them.'],
        },
    });

    const HINT_STEPS = {
        'tab:start': [['Kliknij, gdy zgubisz się w innej zakładce.', 'Click when you get lost in another tab.'], ['Krok 1 to temat, Krok 2 to działanie w tym temacie.', 'Step 1 is a topic, step 2 is what you do in it.']],
        'tab:home': [['Kliknij, aby zobaczyć wszystkie urządzenia i osoby.', 'Click to see every device and person.'], ['Strefa decyduje, co urządzenie widzi w domu i w internecie.', 'A zone decides what a device can reach at home and online.']],
        'tab:rules': [['Zacznij od gotowego scenariusza u góry.', 'Start with a ready scenario at the top.'], ['Zmiany działają od razu i możesz je wyłączyć tym samym przełącznikiem.', 'Changes apply at once and the same switch turns them off.']],
        'tab:stats': [['Zajrzyj, gdy chcesz sprawdzić, co router zatrzymał.', 'Look here to check what the router stopped.'], ['To tylko podgląd. Niczego tu nie zmienisz przypadkiem.', 'It is a read-only view. Nothing changes by accident.']],
        'tool:search': [['Kliknij albo naciśnij Ctrl+K i zacznij pisać.', 'Click or press Ctrl+K and start typing.'], ['Pokazuje pasujące urządzenia, osoby i polecenia. Enter wybiera pierwsze.', 'It lists matching devices, people and commands. Enter picks the first.']],
        'tool:refresh': [['Kliknij, gdy chcesz mieć pewność, że widzisz najnowszy stan.', 'Click when you want to be sure you see the latest state.'], ['Panel i tak odświeża się sam, gdy router zgłosi zmianę.', 'The panel also refreshes itself when the router reports a change.']],
        'tool:notif': [['Kliknij, gdy na dzwonku widać liczbę.', 'Click when the bell shows a number.'], ['Liczba na dzwonku to sprawy czekające na Twoją decyzję.', 'The number on the bell is the items waiting for your decision.']],
        'tool:density': [['Zostań w trybie Dom, jeśli nie potrzebujesz szczegółów technicznych.', 'Stay in Home mode unless you need technical details.'], ['W trybie Ekspert podpowiedzi kameleona są wyłączone.', 'In Expert mode the chameleon’s tips are off.']],
        'tool:theme': [['Kliknij, aby przełączyć jasny i ciemny wygląd.', 'Click to switch between light and dark.'], ['Zmienia tylko wygląd, nie działanie sieci.', 'It changes only the look, not the network.']],
        'tool:advanced': [['Zajrzyj tu tylko wtedy, gdy wiesz, czego szukasz.', 'Go there only when you know what you are looking for.'], ['Otwiera się pełny panel techniczny w tej samej karcie.', 'The full technical panel opens in the same tab.']],

        'goal:decisions': [['Kliknij, a potem przy każdej sprawie wybierz jeden przycisk.', 'Click, then pick one button for each item.'], ['Nieznane urządzenie możesz bezpiecznie zablokować i później odblokować.', 'You can safely block an unknown device and unblock it later.']],
        'goal:control': [['Kliknij i wybierz rodzaj ograniczenia.', 'Click and choose the kind of limit.'], ['Pauza dotyczy wszystkich urządzeń wybranej osoby.', 'A pause covers every device of the chosen person.']],
        'goal:wifi': [['Kliknij, aby pokazać kod QR albo zmienić hasło.', 'Click to show the QR code or change the password.'], ['Kod QR zawiera nazwę sieci i hasło. Telefon łączy się po zeskanowaniu.', 'The QR code holds the network name and password. A phone joins once it scans it.']],
        'goal:diagnose': [['Kliknij i wybierz, co nie działa.', 'Click and choose what is not working.'], ['Sprawdzanie niczego nie zmienia, dopóki sam nie klikniesz naprawy.', 'Checking changes nothing until you click a fix yourself.']],
        'goal:people': [['Kliknij, aby zobaczyć osoby i urządzenia albo dodać nowe.', 'Click to see people and devices or add new ones.'], ['Urządzenie bez właściciela nie podlega zasadom żadnej osoby.', 'A device with no owner falls under nobody’s rules.']],
        'goal:safety': [['Kliknij, aby zobaczyć liczby i tarczę bankowości.', 'Click to see the numbers and the banking shield.'], ['Ochrona działa sama w tle. Tu tylko sprawdzasz jej stan.', 'Protection runs by itself. Here you only check on it.']],
        'goal:router': [['Kliknij i wybierz ustawienie z listy.', 'Click and pick a setting from the list.'], ['Każde ustawienie otwiera się z boku i pyta przed zmianą.', 'Each setting opens at the side and asks before changing anything.']],
        'goal:map': [['Kliknij, aby zobaczyć urządzenia na mapie stref.', 'Click to see devices on the zone map.'], ['Kolor kropki przy urządzeniu mówi, czy działa.', 'The dot next to a device shows whether it works.']],

        'control:family-break': [['Kliknij raz, aby zacząć. Kliknij ponownie, aby skończyć wcześniej.', 'Click once to start. Click again to end early.'], ['Po 45 minutach internet wraca sam.', 'After 45 minutes the internet returns by itself.']],
        'control:study': [['Kliknij i wybierz osobę.', 'Click and choose the person.'], ['Tryb działa, dopóki go nie wyłączysz w Zasadach.', 'The mode stays on until you turn it off in Rules.']],
        'control:schedules': [['Kliknij, aby przejść do Zasad.', 'Click to go to Rules.'], ['Harmonogram powtarza się co tydzień o tych samych godzinach.', 'A schedule repeats every week at the same hours.']],
        'control:pause-person': [['Kliknij imię, aby wstrzymać. Kliknij jeszcze raz, aby wznowić.', 'Click a name to pause. Click it again to resume.'], ['Po 30 minutach internet wraca sam.', 'After 30 minutes the internet returns by itself.']],
        'control:block-site': [['Wpisz adres, wybierz „dla kogo” i kliknij.', 'Type the address, pick who, and click.'], ['Blokadę usuniesz w Zasadach, na liście stron.', 'Remove the block in Rules, in the website list.']],
        'wifi:qr': [['Kliknij i skieruj aparat telefonu na kod.', 'Click and point a phone camera at the code.'], ['Hasło skopiujesz też przyciskiem pod kodem.', 'You can also copy the password with the button under the code.']],
        'wifi:settings': [['Kliknij, wpisz nową nazwę lub hasło i zapisz.', 'Click, enter a new name or password and save.'], ['Po zmianie hasła każde urządzenie trzeba połączyć ponownie.', 'After a password change every device has to reconnect.']],
        'diagnose:internet': [['Kliknij i poczekaj kilka sekund na wynik.', 'Click and wait a few seconds for the result.'], ['Test niczego nie zmienia w ustawieniach.', 'The test changes no settings.']],
        'diagnose:site': [['Kliknij, wybierz osobę lub urządzenie i wpisz adres.', 'Click, pick a person or device and type the address.'], ['Jeśli stronę coś blokuje, zobaczysz przycisk, który to zdejmie.', 'If something blocks the site, you get a button that removes the block.']],
        'diagnose:device': [['Kliknij i wybierz urządzenie z listy.', 'Click and choose the device from the list.'], ['Sprawdzanie niczego nie zmienia.', 'Checking changes nothing.']],
        'people:add-device': [['Podłącz sprzęt do Wi-Fi, a potem kliknij tutaj.', 'Connect the device to Wi-Fi, then click here.'], ['Nowe urządzenie nie ma internetu, dopóki go nie zatwierdzisz.', 'A new device has no internet until you approve it.']],
        'people:add-person': [['Kliknij, wpisz imię i wybierz rodzaj osoby.', 'Click, enter a name and pick the kind of person.'], ['Potem przypiszesz tej osobie jej urządzenia.', 'Then you assign their devices to them.']],
        'people:move-zone': [['Kliknij, wybierz urządzenie i nową strefę.', 'Click, choose the device and the new zone.'], ['Zmiana działa od razu. Możesz ją cofnąć przyciskiem „Cofnij”.', 'The change applies at once. Undo it with the Undo button.']],
        'people:board': [['Kliknij, aby zobaczyć wszystkie strefy obok siebie.', 'Click to see every zone side by side.'], ['Otwiera się zakładka „Dom i Strefy”.', 'The “Home & Zones” tab opens.']],
        'safety:banking': [['Kliknij „Wybierz osoby”, aby zdecydować, kogo chronić.', 'Click “Choose people” to decide who is protected.'], ['Działa tylko na czas otwartej strony banku.', 'It acts only while the bank’s website is open.']],
        'safety:stats': [['Kliknij, aby przejść do Statystyk.', 'Click to go to Statistics.'], ['To tylko podgląd, nic się nie zmieni.', 'It is a read-only view; nothing changes.']],

        'router:updates': [['Kliknij, aby sprawdzić, czy jest nowa wersja.', 'Click to check for a new version.'], ['Na czas aktualizacji internet zniknie na kilka minut.', 'During an update the internet is gone for a few minutes.']],
        'router:backup': [['Kliknij, aby zapisać nową kopię.', 'Click to save a new backup.'], ['Kopia pozwala wrócić do ustawień po awarii karty.', 'A backup lets you restore the settings after a card failure.']],
        'router:wifi-settings': [['Kliknij, wpisz nową nazwę lub hasło i zapisz.', 'Click, enter a new name or password and save.'], ['Po zmianie hasła urządzenia trzeba połączyć ponownie.', 'After a password change devices have to reconnect.']],
        'router:power': [['Kliknij i wybierz rodzaj restartu.', 'Click and choose the kind of restart.'], ['Podczas restartu routera internet znika na kilka minut.', 'While the router restarts, the internet is gone for a few minutes.']],
        'router:phone-notifications': [['Otwórz to na telefonie i kliknij „Włącz”.', 'Open this on your phone and click Turn on.'], ['Telefon zapyta o zgodę na powiadomienia.', 'The phone asks for permission to show notifications.']],
        'router:language': [['Wybierz język z listy.', 'Pick a language from the list.'], ['Język zmienisz z powrotem w tym samym miejscu.', 'Change it back in the same place.']],
        'router:assistant': [['Kliknij, aby włączyć lub wyłączyć.', 'Click to turn it on or off.'], ['Działa na routerze, bez wysyłania rozmów na zewnątrz.', 'It runs on the router without sending conversations outside.']],
        'router:printer': [['Kliknij i wybierz drukarkę oraz osoby.', 'Click and choose the printer and the people.'], ['Inne urządzenia nadal jej nie widzą.', 'Other devices still cannot see it.']],
        'router:casting': [['Kliknij i włącz przesyłanie obrazu.', 'Click and turn casting on.'], ['Strefy zostają oddzielone; przechodzi tylko wyszukiwanie telewizora.', 'Zones stay apart; only finding the TV goes through.']],
        'router:cameras': [['Kliknij i wskaż kamery oraz rejestrator.', 'Click and mark the cameras and recorder.'], ['Kamery nie zajrzą do Twoich komputerów.', 'Cameras cannot reach your computers.']],
        'router:provider': [['Wpisz dane od operatora tylko wtedy, gdy ich wymaga.', 'Enter provider details only if your provider requires them.'], ['Zła zmiana może odciąć internet; można ją cofnąć tym samym oknem.', 'A wrong change can cut the internet; undo it in the same window.']],
        'router:remote-access': [['Kliknij i dodaj urządzenie, z którego chcesz się łączyć.', 'Click and add the device you want to connect from.'], ['Połączenie jest szyfrowane; żaden port nie zostaje otwarty.', 'The connection is encrypted; no port is opened.']],
        'router:admin-keys': [['Kliknij i dodaj klucz na drugim telefonie lub komputerze.', 'Click and add a key on a second phone or computer.'], ['Każdy klucz pozwala zalogować się do ustawień.', 'Each key can sign in to the settings.']],
        'router:recovery': [['Kliknij, zapisz frazę na papierze i schowaj ją.', 'Click, write the phrase on paper and keep it safe.'], ['Kto zna frazę, odzyska dostęp do routera.', 'Whoever knows the phrase can recover access to the router.']],
        'router:browser-install': [['Kliknij i postępuj według instrukcji na urządzeniu.', 'Click and follow the steps on the device.'], ['Przeglądarka sama pobiera zasady z routera.', 'The browser fetches the rules from the router by itself.']],

        'zone:trusted': [['Przenoś tu tylko sprzęt rodziny, który znasz.', 'Move only family equipment you know here.'], ['Urządzenia tej strefy widzą się nawzajem.', 'Devices in this zone can see each other.']],
        'zone:iot': [['Przenoś tu telewizory, kamery, gniazdka i czujniki.', 'Move TVs, cameras, plugs and sensors here.'], ['Ta strefa nie widzi Twoich komputerów ani telefonów.', 'This zone cannot see your computers or phones.']],
        'zone:guest': [['Przenoś tu telefony i laptopy gości.', 'Move guests’ phones and laptops here.'], ['Goście mają internet i nic więcej.', 'Guests get internet and nothing else.']],
        'zone:quarantine': [['Zdecyduj: przenieś urządzenie do strefy albo je zablokuj.', 'Decide: move the device to a zone or block it.'], ['Nowe urządzenia trafiają tu same.', 'New devices land here by themselves.']],
        'zone:system': [['Nie musisz tu nic zmieniać.', 'You do not need to change anything here.'], ['Służą routerowi i jego administracji.', 'They serve the router and its administration.']],
        'device:card': [['Kliknij nazwę po szczegóły albo „Zmień”, aby przenieść.', 'Click the name for details or Change to move it.'], ['Zmiana strefy działa od razu.', 'A zone change applies at once.']],
        'device:move': [['Kliknij i wybierz nową strefę.', 'Click and choose the new zone.'], ['Zmianę cofniesz przyciskiem „Cofnij”.', 'Undo it with the Undo button.']],
        'device:block': [['Kliknij, aby odciąć urządzenie.', 'Click to cut the device off.'], ['Odblokujesz je w tym samym miejscu.', 'Unblock it in the same place.']],
        'device:unblock': [['Kliknij, aby przywrócić dostęp.', 'Click to restore access.'], ['Urządzenie wraca do swojej poprzedniej strefy.', 'The device returns to its previous zone.']],
        'person:card': [['Kliknij „Profil”, aby zobaczyć szczegóły.', 'Click Profile for details.'], ['Zasady tej osoby obejmują wszystkie jej urządzenia.', 'This person’s rules cover all their devices.']],
        'person:pause': [['Kliknij i wybierz, na jak długo.', 'Click and choose for how long.'], ['Internet wraca sam po wybranym czasie.', 'The internet returns by itself after the chosen time.']],
        'person:resume': [['Kliknij, aby od razu przywrócić internet.', 'Click to bring the internet back now.'], ['Działa na wszystkich urządzeniach tej osoby.', 'It applies to all of this person’s devices.']],
        'person:profile': [['Kliknij, aby otworzyć ustawienia osoby.', 'Click to open the person’s settings.'], ['Samo otwarcie profilu niczego nie zmienia.', 'Opening the profile changes nothing.']],
        'home:mode-board': [['Kliknij, aby zobaczyć strefy jako kolumny.', 'Click to see zones as columns.'], ['Widok zmienia tylko układ, nie urządzenia.', 'The view changes only the layout, not the devices.']],
        'home:mode-people': [['Kliknij, aby zobaczyć listę osób.', 'Click to see the list of people.'], ['Pauza osoby obejmuje wszystkie jej urządzenia.', 'A person’s pause covers all their devices.']],
        'home:mode-devices': [['Kliknij, aby zobaczyć sprzęt według rodzaju.', 'Click to see equipment by type.'], ['Widok zmienia tylko układ, nie urządzenia.', 'The view changes only the layout, not the devices.']],
        'home:filter-all': [['Kliknij, aby zdjąć filtr.', 'Click to clear the filter.'], ['Filtr zmienia tylko widok.', 'The filter changes only the view.']],
        'home:filter-online': [['Kliknij, aby ukryć wyłączone urządzenia.', 'Click to hide devices that are off.'], ['Filtr zmienia tylko widok.', 'The filter changes only the view.']],
        'home:filter-blocked': [['Kliknij, aby zobaczyć zablokowane urządzenia.', 'Click to see blocked devices.'], ['Przy każdym jest przycisk „Odblokuj”.', 'Each one has an Unblock button.']],
        'home:filter-quarantine': [['Kliknij i zdecyduj o każdym urządzeniu.', 'Click and decide on each device.'], ['Do decyzji urządzenia nie mają internetu.', 'Until you decide, the devices have no internet.']],
        'home:filter-unassigned': [['Kliknij i przypisz każdemu urządzeniu właściciela.', 'Click and give each device an owner.'], ['Bez właściciela urządzenie nie podlega zasadom żadnej osoby.', 'Without an owner a device falls under nobody’s rules.']],
        'rules:recipes': [['Kliknij scenariusz i odpowiedz na dwa pytania.', 'Click a scenario and answer two questions.'], ['Scenariusz pojawi się na liście aktywnych polityk.', 'The scenario appears in the list of active policies.']],
        'recipe:night_quiet': [['Kliknij, wybierz osobę i godziny.', 'Click, pick the person and the hours.'], ['Działa co noc, dopóki go nie wyłączysz.', 'It runs every night until you turn it off.']],
        'recipe:study_mode': [['Kliknij i wybierz osobę.', 'Click and choose the person.'], ['Działa, dopóki go nie wyłączysz.', 'It stays on until you turn it off.']],
        'recipe:family_break': [['Kliknij i wybierz osobę lub strefę oraz czas.', 'Click and pick a person or zone and the time.'], ['Internet wraca sam po wybranym czasie.', 'The internet returns by itself after the chosen time.']],
        'recipe:smart_home_safe': [['Kliknij i wybierz urządzenia.', 'Click and choose the devices.'], ['Ogranicza tylko wybrane urządzenia.', 'It limits only the chosen devices.']],
        'recipe:custom_rule': [['Kliknij i ustaw kogo, kiedy i co blokować.', 'Click and set who, when and what to block.'], ['Zasadę wyłączysz albo usuniesz na liście polityk.', 'Turn off or remove the rule in the policy list.']],
        'rules:quick-site': [['Wpisz adres, wybierz zakres i kliknij „Zablokuj stronę”.', 'Type the address, pick the scope and click Block site.'], ['Blokada trafi na listę na dole zakładki.', 'The block appears in the list at the bottom of the tab.']],
        'rules:cat-scope': [['Najpierw wybierz z listy, dla kogo.', 'First choose who from the list.'], ['Przełączniki pokazują stan dla tego wyboru.', 'The switches show the state for that choice.']],
        'cat:social': [['Włącz przełącznik dla wybranego zakresu.', 'Turn the switch on for the chosen scope.'], ['Wyłączysz go tym samym przełącznikiem.', 'Turn it off with the same switch.']],
        'cat:ads': [['Włącz przełącznik dla wybranego zakresu.', 'Turn the switch on for the chosen scope.'], ['Jeśli jakaś strona przestanie działać, dodaj dla niej wyjątek.', 'If a site stops working, add an exception for it.']],
        'cat:adult': [['Włącz przełącznik dla wybranego zakresu.', 'Turn the switch on for the chosen scope.'], ['Wyłączysz go tym samym przełącznikiem.', 'Turn it off with the same switch.']],
        'cat:gambling': [['Włącz przełącznik dla wybranego zakresu.', 'Turn the switch on for the chosen scope.'], ['Wyłączysz go tym samym przełącznikiem.', 'Turn it off with the same switch.']],
        'cat:malware': [['Zostaw włączone dla całego domu.', 'Keep it on for the whole home.'], ['Listy niebezpiecznych stron aktualizują się same.', 'The lists of dangerous sites update by themselves.']],
        'rules:shields': [['Włącz przełącznik przy każdej osobie, którą chcesz chronić.', 'Turn the switch on next to each person you want to protect.'], ['Działa tylko na czas otwartej strony banku.', 'It acts only while the bank’s website is open.']],
        'rules:safe-search': [['Kliknij i wybierz osoby lub urządzenia.', 'Click and choose people or devices.'], ['Działa w popularnych wyszukiwarkach i na YouTube.', 'It works in popular search engines and on YouTube.']],
        'rules:ai-access': [['Kliknij i zdecyduj, kto może korzystać z AI.', 'Click and decide who may use AI.'], ['Pozostali nie otworzą tych usług.', 'Everyone else cannot open those services.']],
        'rules:active-policies': [['Użyj przełącznika, aby wyłączyć zasadę na chwilę.', 'Use the switch to turn a rule off for a while.'], ['Wyłączona zasada zostaje na liście i możesz ją włączyć ponownie.', 'A rule turned off stays in the list and can be turned on again.']],
        'rules:custom-sites': [['Kliknij „Usuń” przy regule, której już nie chcesz.', 'Click Remove next to a rule you no longer want.'], ['Usunięcie działa od razu.', 'Removal applies at once.']],
        'stats:traffic': [['Porównaj godziny, aby zobaczyć, kiedy dom jest najbardziej aktywny.', 'Compare hours to see when the home is busiest.'], ['To tylko podgląd.', 'It is a read-only view.']],
        'stats:categories': [['Sprawdź, która lista blokuje najwięcej.', 'See which list blocks the most.'], ['To tylko podgląd.', 'It is a read-only view.']],
        'stats:top-domains': [['Jeśli znana strona nie działa, kliknij przy niej „Odblokuj”.', 'If a known site does not work, click Allow next to it.'], ['Wyjątek obejmie cały dom.', 'The exception covers the whole home.']],
        'stats:unblock-domain': [['Kliknij tylko dla strony, której ufasz.', 'Click only for a site you trust.'], ['Wyjątek usuniesz w Zasadach.', 'Remove the exception in Rules.']],
        'stats:internet-use': [['Jeśli internet zwalnia, sprawdź pierwsze urządzenie na liście.', 'If the internet is slow, check the first device on the list.'], ['Kliknij urządzenie, aby otworzyć jego profil.', 'Click a device to open its profile.']],
        'stats:ai-use': [['Zobacz, czy z AI korzystają te osoby, które powinny.', 'See whether the right people use AI.'], ['„Szczegóły” otwierają zasady dostępu do AI.', 'Details opens the AI access rules.']],
        'stats:health': [['Jeśli temperatura jest wysoka, przestaw router w chłodniejsze miejsce.', 'If it runs hot, move the router somewhere cooler.'], ['Router sam sprawdza swoje usługi.', 'The router checks its own services.']],
        'stats:audit': [['Użyj filtrów nad listą.', 'Use the filters above the list.'], ['Wpisów nie da się zmienić ani usunąć.', 'Entries cannot be changed or deleted.']],
    };

    function pick(pair, isPl) {
        return Array.isArray(pair) ? (isPl ? pair[0] : pair[1]) : '';
    }

    function getUiHint(key, isPl = true) {
        const item = UI_HINTS[key];
        if (!item) return null;
        const steps = HINT_STEPS[key] || [];
        return {
            title: pick(item.title, isPl),
            body: pick(item.body, isPl),
            todo: pick(item.todo || steps[0], isPl),
            how: pick(item.how || steps[1], isPl),
        };
    }

    window.GadnetHubGuide = { HOME_TOPICS, UI_HINTS, HINT_STEPS, getUiHint, fold, matchTopics, nearestTopics, siteToBlock, siteToUnblock, siteNotWorking };
})();
