with open(
    "C:/app/alpine/router/locale/pl/LC_MESSAGES/messages.po", "a", encoding="utf-8"
) as f:
    f.write(
        '\n\n#: api/templates/admin_dashboard.html\nmsgid "Active Devices"\nmsgstr "Aktywne urządzenia"\n'
    )
    f.write(
        '\n#: api/templates/admin_dashboard.html\nmsgid "Error loading data"\nmsgstr "Błąd ładowania danych"\n'
    )
    f.write(
        '\n#: api/templates/admin_dashboard.html\nmsgid "Network Dashboard - Command Center"\nmsgstr "Panel sieci - Centrum dowodzenia"\n'
    )
print("Appended missing strings to messages.po")
