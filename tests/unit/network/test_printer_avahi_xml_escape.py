#!/usr/bin/env python3

import types
import xml.etree.ElementTree as ET

from api.network.printing.reflector_extension import build_service_file_xml


def _target(device_name: str):
    return types.SimpleNamespace(device_name=device_name)


def test_xml_is_wellformed_and_no_injection():
    malicious_device = (
        "</txt-record></service>"
        "<service><type>_ssh._tcp</type><port>22</port></service>"
        "<service><type>_x._tcp</type>"
    )
    xml = build_service_file_xml(
        service_name="HP & Co <DeskJet>",
        target=_target(malicious_device),
        ipp_port=6310,
    )

    root = ET.fromstring(xml)

    services = root.findall("service")
    assert len(services) == 2
    types_present = {s.find("type").text for s in services}
    assert types_present == {"_ipps._tcp", "_ipp._tcp"}

    assert "_ssh._tcp" not in {s.find("type").text for s in root.iter("service")}
    assert root.find("name").text == "HP & Co <DeskJet>"


def test_benign_input_still_renders():
    xml = build_service_file_xml(
        service_name="GADNET-Printer",
        target=_target("Canon PIXMA"),
        ipp_port=6310,
    )
    root = ET.fromstring(xml)
    assert root.find("name").text == "GADNET-Printer"
    assert len(root.findall("service")) == 2


def test_instance_name_is_bounded_to_63_octets():
    xml = build_service_file_xml(
        service_name="Ż" * 63, target=_target("printer"), ipp_port=6310
    )
    name = ET.fromstring(xml).find("name").text
    assert len(name.encode("utf-8")) <= 63
    assert name == "Ż" * 31
