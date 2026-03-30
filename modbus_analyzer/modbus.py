from __future__ import annotations

from dataclasses import replace

from .types import ModbusEvent


class ModbusDecodeError(ValueError):
    pass


def _u16(b: bytes) -> int:
    return int.from_bytes(b, byteorder="big", signed=False)


def decode_mbap_and_pdu(payload: bytes, *, kind: str = "unknown") -> ModbusEvent | None:
    """
    Decode a Modbus/TCP ADU from raw TCP payload bytes.

    Returns None when payload is clearly too short to be Modbus/TCP.
    """
    if len(payload) < 8:
        return None

    transaction_id = _u16(payload[0:2])
    protocol_id = _u16(payload[2:4])
    length = _u16(payload[4:6])
    unit_id = payload[6]
    pdu = payload[7:]

    # Basic sanity: Modbus/TCP protocol_id should be 0. Keep it but note if odd.
    notes: list[str] = []
    if protocol_id != 0:
        notes.append(f"Non-zero protocol_id={protocol_id}")

    if not pdu:
        # No function code available
        return ModbusEvent(
            transaction_id=transaction_id,
            protocol_id=protocol_id,
            length=length,
            unit_id=unit_id,
            function_code=None,
            raw_pdu=pdu,
            kind=kind,  # type: ignore[arg-type]
            notes=notes,
        )

    function_code = pdu[0]
    event = ModbusEvent(
        transaction_id=transaction_id,
        protocol_id=protocol_id,
        length=length,
        unit_id=unit_id,
        function_code=function_code,
        raw_pdu=pdu,
        kind=kind,  # type: ignore[arg-type]
        notes=notes,
    )
    return decode_pdu_fields(event)


def decode_pdu_fields(event: ModbusEvent) -> ModbusEvent:
    """
    Decode common Modbus function fields from the PDU.

    Handles the most common request PDUs for analysis purposes:
    - 0x01/0x02/0x03/0x04: Read (address, quantity)
    - 0x05: Write single coil (address, value)
    - 0x06: Write single register (address, value)
    - 0x0F: Write multiple coils (address, quantity, values not fully expanded)
    - 0x10: Write multiple registers (address, quantity, values)
    - 0x17: Read/Write Multiple Registers (read addr/qty + write addr/qty + values)
    """
    if event.raw_pdu is None or len(event.raw_pdu) < 1 or event.function_code is None:
        return event

    fc = event.function_code
    pdu = event.raw_pdu

    # Exception response: function code + 0x80, then 1 byte exception code
    if fc & 0x80:
        exc_code = pdu[1] if len(pdu) > 1 else None
        return replace(
            event,
            extra={**event.extra, "exception_code": exc_code},
        )

    def need(n: int) -> None:
        if len(pdu) < n:
            raise ModbusDecodeError(f"PDU too short for function {fc:#x}: need {n}, got {len(pdu)}")

    try:
        if fc in (0x01, 0x02, 0x03, 0x04):
            # Request: fc(1) + addr(2) + qty(2)
            need(5)
            addr = _u16(pdu[1:3])
            qty = _u16(pdu[3:5])
            return replace(event, address=addr, quantity=qty)

        if fc in (0x05, 0x06):
            # Request: fc(1) + addr(2) + value(2)
            need(5)
            addr = _u16(pdu[1:3])
            value = _u16(pdu[3:5])
            return replace(event, address=addr, value=value)

        if fc == 0x0F:
            # Request: fc(1) + addr(2) + qty(2) + byte_count(1) + coil_bytes(N)
            need(6)
            addr = _u16(pdu[1:3])
            qty = _u16(pdu[3:5])
            byte_count = pdu[5]
            coil_bytes = pdu[6 : 6 + byte_count]
            return replace(
                event,
                address=addr,
                quantity=qty,
                extra={**event.extra, "byte_count": byte_count, "coil_bytes_len": len(coil_bytes)},
            )

        if fc == 0x10:
            # Request: fc(1) + addr(2) + qty(2) + byte_count(1) + values(2*qty)
            need(6)
            addr = _u16(pdu[1:3])
            qty = _u16(pdu[3:5])
            byte_count = pdu[5]
            values_bytes = pdu[6 : 6 + byte_count]
            values: list[int] = []
            if len(values_bytes) >= 2:
                for i in range(0, len(values_bytes) - (len(values_bytes) % 2), 2):
                    values.append(_u16(values_bytes[i : i + 2]))
            return replace(
                event,
                address=addr,
                quantity=qty,
                values=values if values else None,
                extra={**event.extra, "byte_count": byte_count, "values_len": len(values)},
            )

        if fc == 0x17:
            # Request:
            # fc(1)
            # read_addr(2) read_qty(2)
            # write_addr(2) write_qty(2)
            # byte_count(1)
            # write_values(2*write_qty)
            need(10)
            read_addr = _u16(pdu[1:3])
            read_qty = _u16(pdu[3:5])
            write_addr = _u16(pdu[5:7])
            write_qty = _u16(pdu[7:9])
            byte_count = pdu[9]
            values_bytes = pdu[10 : 10 + byte_count]
            values: list[int] = []
            if len(values_bytes) >= 2:
                for i in range(0, len(values_bytes) - (len(values_bytes) % 2), 2):
                    values.append(_u16(values_bytes[i : i + 2]))

            # For downstream write-focused rules, keep address/quantity aligned to the write range.
            return replace(
                event,
                address=write_addr,
                quantity=write_qty,
                read_address=read_addr,
                read_quantity=read_qty,
                write_address=write_addr,
                write_quantity=write_qty,
                values=values if values else None,
                extra={**event.extra, "byte_count": byte_count, "values_len": len(values)},
            )

    except ModbusDecodeError as e:
        return replace(event, notes=[*event.notes, str(e)])

    # Unknown / not decoded
    return event

