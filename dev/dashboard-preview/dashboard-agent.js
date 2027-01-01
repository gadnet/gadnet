(() => {
    const polish = document.documentElement.lang === 'pl';
    const copy = (pl, en) => polish ? pl : en;
    const normalize = text => text.trim().toLocaleLowerCase().replace(/[.?!]+$/g, '');
    const read = async path => {
        const response = await fetch(`/admin/api${path}`);
        if (!response.ok) throw new Error(copy('Nie udało się pobrać danych.', 'Could not load data.'));
        return response.json();
    };
    const deviceRow = device => ({
        name: device.name,
        mac: device.mac_address,
        ip: device.ip_address,
        zone: device.zone,
        type: device.device_type,
    });
    const devices = async () => (await read('/devices')).devices.map(deviceRow);
    const users = async () => (await read('/users')).users;
    const zones = async () => (await read('/zones')).zones;
    const policies = async () => (await read('/dns-filter')).policies;
    const internet = () => read('/internet-access');
    const commands = {
        get_status: {
            example: copy('Sprawdź stan internetu', 'Check internet status'),
            run: async () => {
                const {internet_connectivity: connection} = await read('/dashboard');
                if (!connection || connection.unavailable) return {message: copy('Brak danych o połączeniu.', 'Connection status is unavailable.')};
                const message = connection.status === 'online'
                    ? copy('Połączenie z internetem działa.', 'The internet connection is online.')
                    : copy('Połączenie z internetem wymaga sprawdzenia.', 'The internet connection needs attention.');
                return {message};
            },
        },
        list_devices: {
            example: copy('Pokaż urządzenia w sieci', 'List network devices'),
            run: devices,
        },
        get_device: {
            example: copy('Pokaż szczegóły urządzenia', 'Show details for device'),
            run: async name => (await devices()).filter(({name: deviceName, mac, ip}) =>
                [deviceName, mac, ip].some(value => value && normalize(value) === name)),
        },
        list_users: {
            example: copy('Pokaż użytkowników', 'List users'),
            run: users,
        },
        list_zones: {
            example: copy('Pokaż strefy', 'List zones'),
            run: zones,
        },
        list_policies: {
            example: copy('Pokaż polityki DNS', 'List DNS policies'),
            run: policies,
        },
        list_internet_rules: {
            example: copy('Pokaż reguły dostępu do internetu', 'List internet access rules'),
            run: async () => (await internet()).rules.map(rule => ({name: rule.note || rule.target})),
        },
    };
    let history = [];
    const historyKey = 'gadnet-preview-agent-history';
    try {
        const saved = JSON.parse(sessionStorage.getItem(historyKey));
        if (Array.isArray(saved)) history = saved.slice(0, 10);
    } catch {}

    function setHistory(items) {
        history = items;
        try { sessionStorage.setItem(historyKey, JSON.stringify(history)); } catch {}
    }

    async function help() {
        const [deviceRows, userRows, zoneRows, policyRows, access] = await Promise.all([
            devices(), users(), zones(), policies(), internet(),
        ]);
        const names = rows => rows.slice(0, 5).map(row => row.name || row.display_name || row.username).filter(Boolean);
        return {
            operations: Object.keys(commands),
            context: {
                devices: names(deviceRows),
                users: names(userRows),
                zones: names(zoneRows),
                policies: names(policyRows),
                profiles: names(access.profiles),
            },
        };
    }

    async function plan(prompt) {
        const query = normalize(prompt);
        const detailPrefix = `${normalize(commands.get_device.example)} `;
        const match = Object.values(commands).find(({example}) => normalize(example) === query);
        let message = copy('Wybierz przykładowe polecenie w pomocy. Zmiany ustawień wykonasz na routerze.', 'Choose an example command in Help. You can change settings on the router.');
        let data;
        if (query.startsWith(detailPrefix) || (match && match !== commands.get_device)) {
            const result = query.startsWith(detailPrefix)
                ? await commands.get_device.run(query.slice(detailPrefix.length).trim().replace(/^[«„"“]|[»”"]$/g, ''))
                : await match.run();
            if (Array.isArray(result)) {
                data = result;
                message = data.length ? copy('Wyniki w danych przykładowych.', 'Results from sample data.') : copy('Nie znaleziono wyników.', 'No results found.');
            } else {
                message = result.message;
            }
        }
        setHistory([{prompt, speech_text: message, timestamp: new Date().toLocaleString()}, ...history].slice(0, 10));
        return {message, details: data?.length ? {results: [{data}]} : undefined};
    }

    window.GadnetAuth = {
        async apiCall(path, options) {
            switch (path) {
                case '/voice/status': return {enabled: true, stt_ready: false};
                case '/voice/history': return {history};
                case '/voice/history/clear': setHistory([]); return {};
                case '/voice/assistant/help': return help();
                case '/voice/assistant/plan': return plan(JSON.parse(options.body).prompt);
                default: throw new Error(copy('To polecenie jest dostępne na routerze.', 'This command is available on the router.'));
            }
        },
    };
})();
