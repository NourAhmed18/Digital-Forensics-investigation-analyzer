
"""Network connections and interface collection."""

import json
import socket
from datetime import datetime, timezone
from pathlib import Path

import psutil


def get_process_name(pid):
    """Return the process name when accessible."""

    if pid is None:
        return None

    try:
        return psutil.Process(pid).name()
    except (
        psutil.NoSuchProcess,
        psutil.AccessDenied,
        psutil.ZombieProcess,
        OSError,
    ):
        return None


def collect_connections():
    """Collect TCP and UDP connections."""

    connections = []
    collection_error = None
    skipped_records = 0

    try:
        raw_connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError) as error:
        return connections, str(error), skipped_records

    for connection in raw_connections:
        try:
            if connection.type == socket.SOCK_STREAM:
                protocol = "TCP"
            elif connection.type == socket.SOCK_DGRAM:
                protocol = "UDP"
            else:
                protocol = "Unknown"

            connections.append({
                "protocol": protocol,
                "local_addr": (
                    connection.laddr.ip if connection.laddr else None
                ),
                "local_port": (
                    connection.laddr.port if connection.laddr else None
                ),
                "remote_addr": (
                    connection.raddr.ip if connection.raddr else None
                ),
                "remote_port": (
                    connection.raddr.port if connection.raddr else None
                ),
                "status": connection.status,
                "pid": connection.pid,
                "process_name": get_process_name(connection.pid),
                "is_listening": (
                    protocol == "TCP"
                    and connection.status == "LISTEN"
                ),
            })

        except (AttributeError, OSError):
            skipped_records += 1

    return connections, collection_error, skipped_records


def collect_interfaces():
    """Collect network interface addresses."""

    interfaces = {}

    for name, addresses in psutil.net_if_addrs().items():
        interfaces[name] = [
            {
                "family": str(address.family),
                "address": address.address,
                "netmask": address.netmask,
                "broadcast": address.broadcast,
                "ptp": address.ptp,
            }
            for address in addresses
        ]

    return interfaces


def write_network(output_file):
    """Collect network artifacts and save them to the supplied path."""

    output_file = Path(output_file)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    connections, collection_error, skipped_records = (
        collect_connections()
    )

    interface_error = None

    try:
        interfaces = collect_interfaces()
    except (psutil.AccessDenied, OSError) as error:
        interfaces = {}
        interface_error = str(error)

    listening = [
        connection
        for connection in connections
        if connection["is_listening"]
    ]

    limitations = [
        "Process names and PIDs may be unavailable without administrator privileges.",
        "The results represent a point-in-time snapshot.",
        "Connections may open or close during collection.",
        "UDP does not use TCP-style listening states.",
        "Some network details may be unavailable due to operating-system permissions.",
    ]

    if collection_error:
        limitations.append(
            "Network connection collection was incomplete."
        )

    if skipped_records:
        limitations.append(
            f"{skipped_records} malformed or inaccessible connection records were skipped."
        )

    if interface_error:
        limitations.append(
            "Network interface collection was incomplete."
        )

    result = {
        "artifact_type": "network_connections",
        "source_tool": f"psutil {psutil.__version__}",
        "command": "psutil.net_connections(kind='inet')",
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "collection_error": collection_error,
        "interface_collection_error": interface_error,
        "limitations": limitations,
        "connection_count": len(connections),
        "skipped_connection_count": skipped_records,
        "listening_count": len(listening),
        "connections": connections,
        "interfaces": interfaces,
    }

    with output_file.open("w", encoding="utf-8") as file:
        json.dump(result, file, indent=2, ensure_ascii=False)

    return result


if __name__ == "__main__":
    project_dir = Path(__file__).resolve().parent.parent
    output_file = project_dir / "output" / "network.json"

    result = write_network(output_file)

    if result["collection_error"]:
        print(
            "Warning: Network collection was incomplete:",
            result["collection_error"],
        )

    if result["interface_collection_error"]:
        print(
            "Warning: Interface collection was incomplete:",
            result["interface_collection_error"],
        )

    print(
        f"Done! Saved {result['connection_count']} connections "
        f"({result['listening_count']} listening, "
        f"{result['skipped_connection_count']} skipped) "
        f"to {output_file}"
    )
