import psutil


def process_tcp_listeners(process: psutil.Process | None = None) -> dict[int, set[str]]:
    process = process if process is not None else psutil.Process()
    listeners: dict[int, set[str]] = {}
    for connection in process.net_connections(kind="tcp"):
        if connection.status == psutil.CONN_LISTEN and connection.laddr:
            address, port = connection.laddr
            listeners.setdefault(port, set()).add(address)
    return listeners
