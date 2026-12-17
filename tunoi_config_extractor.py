from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import uuid
from dataclasses import dataclass
from typing import Any, Callable

import pefile
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


HEADER_SIZE = 5
MAX_TLV_DEPTH = 64


class TLVError(ValueError):
    def __init__(self, offset: int, reason: str):
        self.offset = offset
        self.reason = reason
        super().__init__(f"{reason} at offset 0x{offset:X}")


@dataclass(frozen=True, slots=True)
class TLV:
    tag: int
    offset: int
    length: int
    data: bytes | None
    children: tuple[TLV, ...] = ()

    @property
    def p_type(self) -> int:
        return self.tag & 0x7F

    @property
    def parent(self) -> bool:
        return bool(self.tag & 0x80)


def parse_tlv(data: bytes, *, base_offset: int = 0) -> tuple[TLV, ...]:
    """Parse complete records, enforcing every enclosing TLV's length."""
    data = bytes(data)

    def parse_region(start: int, end: int, depth: int) -> tuple[TLV, ...]:
        if depth > MAX_TLV_DEPTH:
            raise TLVError(base_offset + start, "Maximum TLV nesting depth exceeded")
        nodes = []
        position = start
        while position < end:
            absolute_offset = base_offset + position
            if end - position < HEADER_SIZE:
                raise TLVError(absolute_offset, "Truncated TLV header")
            tag = data[position]
            length = int.from_bytes(data[position + 1:position + HEADER_SIZE], "little")
            value_start = position + HEADER_SIZE
            value_end = value_start + length
            if value_end > end:
                raise TLVError(absolute_offset, "TLV value extends beyond its containing record")
            if tag & 0x80:
                children = parse_region(value_start, value_end, depth + 1)
                value = None
            else:
                children = ()
                value = data[value_start:value_end]
            nodes.append(TLV(tag, absolute_offset, length, value, children))
            position = value_end
        return tuple(nodes)

    return parse_region(0, len(data), 0)


def raw_tlv(node: TLV, error: str | None = None) -> dict[str, Any]:
    """Keep unknown records losslessly, including their original offsets."""
    value = {
        "tag": f"0x{node.tag:02x}",
        "offset": node.offset,
        "length": node.length,
    }
    if node.parent:
        value["children"] = [raw_tlv(child) for child in node.children]
    else:
        value["dataHex"] = node.data.hex()
    if error is not None:
        value["error"] = error
    return value


def _leaf(node: TLV) -> bytes:
    if node.data is None:
        raise ValueError("Expected a leaf TLV")
    return node.data


def _byte(node: TLV) -> int:
    data = _leaf(node)
    if len(data) != 1:
        raise ValueError("Expected a one-byte value")
    return data[0]


def _int32(node: TLV) -> int:
    data = _leaf(node)
    if len(data) != 4:
        raise ValueError("Expected a four-byte integer")
    return int.from_bytes(data, "little", signed=True)


def _text(node: TLV) -> str:
    return _leaf(node).decode("utf-8").rstrip("\0")


def _boolean(decoder: Callable[[TLV], int]) -> Callable[[TLV], bool]:
    def read(node: TLV) -> bool:
        value = decoder(node)
        if value not in (0, 1):
            raise ValueError("Expected a boolean encoded as 0 or 1")
        return bool(value)
    return read


def _enum(names: dict[int, str]) -> Callable[[TLV], dict[str, Any]]:
    def read(node: TLV) -> dict[str, Any]:
        value = _byte(node)
        return {"value": value, "name": names.get(value, "unknown")}
    return read


def _first_value(nodes: tuple[TLV, ...], tag: int, decoder: Callable[[TLV], Any]):
    for node in nodes:
        if node.tag == tag:
            try:
                return decoder(node)
            except ValueError:
                continue
    return None


def _fields(
    nodes: tuple[TLV, ...],
    schema: dict[int, tuple[str, Callable[[TLV], Any]]],
    *,
    repeated: frozenset[int] = frozenset(),
) -> dict[str, Any]:
    result = {}
    unknown = []
    for node in nodes:
        field = schema.get(node.tag)
        if field is None:
            unknown.append(raw_tlv(node))
            continue
        name, decoder = field
        try:
            value = decoder(node)
        except ValueError as exc:
            unknown.append(raw_tlv(node, str(exc)))
            continue
        if node.tag in repeated:
            result.setdefault(name, []).append(value)
        elif name in result:
            unknown.append(raw_tlv(node, f"Duplicate field: {name}"))
        else:
            result[name] = value
    if unknown:
        result["unknownTlvs"] = unknown
    return result


def _blob(node: TLV) -> dict[str, Any]:
    data = _leaf(node)
    return {
        "offset": node.offset + HEADER_SIZE,
        "length": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _parse_error(exc: TLVError) -> dict[str, Any]:
    return {"offset": exc.offset, "message": exc.reason}


def _http_callback(node: TLV) -> dict[str, Any]:
    return _fields(node.children, {
        0x01: ("hosts", _text),
        0x02: ("sleep", _int32),
        0x03: ("sleepRandom", _int32),
    }, repeated=frozenset({0x01}))


def _http_header(node: TLV) -> dict[str, Any]:
    return _fields(node.children, {0x01: ("name", _text), 0x02: ("value", _text)})


def _looks_like_http(node: TLV) -> bool:
    if node.tag != 0x81:
        return False
    # Other listener transports also use type 0x01. Require the HTTP profile's
    # distinguishing fields before assigning HTTP-specific names.
    required = {
        0x02: _int32,
        0x03: _text,
        0x04: _text,
        0x05: _text,
        0x08: _boolean(_int32),
    }
    if any(_first_value(node.children, tag, decoder) is None for tag, decoder in required.items()):
        return False
    return any(
        child.tag == 0x81 and _first_value(child.children, 0x01, _text)
        for child in node.children
    )


def _http_config(node: TLV) -> dict[str, Any]:
    # Legacy HostConf field numbers are documented by the independent parser:
    # https://github.com/monoidic/tuoni-config-extractor/blob/master/extract_config.py
    # Names match https://docs.tuoni.io/REST/Listeners/HttpListener.html.
    return {"offset": node.offset, **_fields(node.children, {
        0x81: ("httpCallbacks", _http_callback),
        0x02: ("port", _int32),
        0x03: ("getUri", _text),
        0x04: ("postUri", _text),
        0x05: ("metadataCookieName", _text),
        0x06: ("metadataPrefix", _text),
        0x07: ("metadataSuffix", _text),
        0x08: ("https", _boolean(_int32)),
        0x09: ("startTime", _text),
        0x0A: ("sleep", _int32),
        0x0B: ("sleepRandom", _int32),
        0x8C: ("headers", _http_header),
        0x0D: ("instantResponses", _boolean(_int32)),
        0x10: ("webProxy", _text),
        0x11: ("webProxyUsername", _text),
        0x12: ("webProxyPassword", _text),
        0x13: ("webProxyWindowsAuth", _boolean(_int32)),
        0x14: ("keepConnectionsAlive", _boolean(_int32)),
    }, repeated=frozenset({0x81, 0x8C}))}


def _configuration(node: TLV, allow_http: bool) -> dict[str, Any]:
    result = _blob(node)
    try:
        nodes = parse_tlv(_leaf(node), base_offset=node.offset + HEADER_SIZE)
    except TLVError as exc:
        return {
            **result, "format": "opaque", "dataHex": node.data.hex(),
            "parseError": _parse_error(exc),
        }
    result["format"] = "tuoni-tlv"
    profiles = []
    unknown = []
    for child in nodes:
        if allow_http and _looks_like_http(child):
            profiles.append(_http_config(child))
        else:
            unknown.append(raw_tlv(child))
    if profiles:
        result["http"] = profiles
    if unknown:
        result["unknownTlvs"] = unknown
    return result


def _execution_policy(node: TLV) -> dict[str, Any]:
    context = _first_value(node.children, 0x01, _byte)
    schema = {
        0x01: ("context", _enum({0: "self", 1: "existing", 2: "new"})),
        0x02: ("channel", _enum({0: "none", 1: "pipe"})),
        0x04: ("suspended", _boolean(_byte)),
        0x05: ("hidden", _boolean(_byte)),
        0x06: ("runAsUsername", _text),
        0x07: ("runAsPassword", _text),
        0x08: ("parentPid", _int32),
    }
    if context == 1:
        schema[0x03] = ("targetPid", _int32)
    elif context == 2:
        schema[0x03] = ("executable", _text)
    return _fields(node.children, schema)


def _exec_unit(node: TLV) -> dict[str, Any]:
    return _fields(node.children, {
        0x01: ("format", _enum({
            0: "SHELLCODE_NATIVE", 1: "DOTNET_EXE", 2: "DOTNET_DLL", 3: "NATIVE_LIB",
        })),
        0x02: ("entrypoint", _text),
        0x03: ("typeIdentifier", _text),
        0x04: ("version", _int32),
    })


def _executable(node: TLV) -> dict[str, Any]:
    wrapper_type = _first_value(node.children, 0x01, _byte)
    schema = {
        0x01: ("wrapperType", _enum({1: "listener", 2: "command"})),
        0x82: ("executionPolicy", _execution_policy),
        0x03: ("code", _blob),
        0x04: ("ipc", _text),
        0x05: ("configuration", lambda child: _configuration(child, wrapper_type in (None, 1))),
        0x87: ("execUnit", _exec_unit),
    }
    if wrapper_type == 2:
        schema[0x06] = ("commandId", _int32)
    return {"kind": "executable_code", "offset": node.offset, **_fields(node.children, schema)}


def _public_key(node: TLV) -> dict[str, Any]:
    data = _leaf(node)
    result = {"derHex": data.hex(), "sha256": hashlib.sha256(data).hexdigest()}
    try:
        key = serialization.load_der_public_key(data)
        spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        result["spkiSha256"] = hashlib.sha256(spki).hexdigest()
        result["pem"] = key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        if isinstance(key, rsa.RSAPublicKey):
            result.update(algorithm="RSA", bits=key.key_size, exponent=key.public_numbers().e)
    except (ValueError, UnsupportedAlgorithm) as exc:
        result["parseError"] = str(exc)
    return result


def _guid(node: TLV) -> dict[str, str]:
    data = _leaf(node)
    if len(data) != 16:
        raise ValueError("Expected a 16-byte GUID")
    # The protocol calls this a GUID/UUID but does not specify byte order.
    return {
        "rawHex": data.hex(),
        "networkOrder": str(uuid.UUID(bytes=data)),
        "windowsOrder": str(uuid.UUID(bytes_le=data)),
    }


def _agent_configuration(node: TLV) -> dict[str, Any]:
    return {"kind": "agent_configuration", "offset": node.offset, **_fields(node.children, {
        0x01: ("publicKey", _public_key),
        0x02: ("keyGuid", _guid),
    })}


def analyze_config(filename: str, data: bytes) -> tuple[tuple[TLV, ...], dict[str, Any]]:
    """Build a report and return its parsed roots for binary extraction."""
    data = bytes(data)
    report = {
        "schemaVersion": 1,
        "sourceFile": filename,
        "decodedResource": {
            "file": f"decrypted_res/{filename}.bin",
            "length": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        },
        "entries": [],
    }
    try:
        nodes = parse_tlv(data)
        if not nodes:
            raise TLVError(0, "Decoded resource contains no TLV records")
    except TLVError as exc:
        report["parseError"] = _parse_error(exc)
        return (), report

    # These are top-level protocol IDs; child IDs have different meanings.
    # https://docs.tuoni.io/InsideView/Protocols/C2_Agent.html
    for node in nodes:
        if node.tag == 0x81:
            entry = _executable(node)
        elif node.tag == 0x8C:
            entry = _agent_configuration(node)
        else:
            entry = {"kind": "unknown", "tlv": raw_tlv(node)}
        report["entries"].append(entry)
    return nodes, report


GLOBAL_RES_PARSER = 0

def searchAndParseMZ(bytes_content):
    mz_index = bytes_content.find(b"MZ")

    if mz_index == -1:
        return False

    mz_content = bytes_content[mz_index:]
    
    try:
        pe = pefile.PE(data=mz_content)
        pe_size = pe.OPTIONAL_HEADER.SizeOfImage

        if hasattr(pe, 'DIRECTORY_ENTRY_DEBUG'):
            for debug_entry in pe.DIRECTORY_ENTRY_DEBUG:
                if hasattr(debug_entry, 'entry'):
                    if hasattr(debug_entry.entry, 'PdbFileName'):
                        print(f"[+] Found PDB filename in C#: {debug_entry.entry.PdbFileName.decode('utf-8', errors='replace')}")

        if pe_size > len(mz_content):
            return mz_content[:len(mz_content)]
        else:
            return mz_content[:pe_size]

    except Exception as e:
        return False


    

def decrypt_shellcode(bytes_content, filename, parsed_resource_dir):
    # Try the usual key first, then each remaining single-byte XOR key.
    trial_keys = [0x55, *range(0x55), *range(0x56, 0x100)]
    bytes_content = bytes(bytes_content)
    for trial_key in trial_keys:
        translation = bytes(value ^ trial_key for value in range(256))
        decrypted_content = bytes_content.translate(translation)
        pe_file_content = searchAndParseMZ(decrypted_content)
        if pe_file_content:
            pe_name = f"CSharp_{filename}_{hex(trial_key)}"
            shellcode_name = f"shellcode_{filename}_{hex(trial_key)}"
            with open(os.path.join(parsed_resource_dir, pe_name), 'wb') as fd:
                fd.write(pe_file_content)
            with open(os.path.join(parsed_resource_dir, shellcode_name), 'wb') as fd:
                fd.write(decrypted_content)
            return {
                "xorKey": hex(trial_key),
                "decodedFile": f"parsed_shellcode/{shellcode_name}",
                "peFile": f"parsed_shellcode/{pe_name}",
            }
    return None

def parse_c2_config(bytes_content, filename, parsed_resource_dir):
    # Keep the original blob alongside the structured JSON description.
    name = f"config_{filename}"
    with open(os.path.join(parsed_resource_dir, name), 'wb') as fd:
        fd.write(bytes_content)
    return f"parsed_shellcode/{name}"


def parse_resource(filename, decrypted_resource_blob, parsed_resource_dir, config_report_path=None):
    global GLOBAL_RES_PARSER
    filename = os.path.basename(filename)
    if config_report_path is None:
        config_report_path = os.path.join(os.path.dirname(parsed_resource_dir), "parsed_config", f"{filename}.json")
    try:
        nodes, report = analyze_config(filename, decrypted_resource_blob)
        success = "parseError" not in report
        if not success:
            error = report["parseError"]
            print(f"Error parsing configuration for {filename}: {error['message']} at offset 0x{error['offset']:X}")
        else:
            code_count = 0
            config_count = 0
            try:
                for node, entry in zip(nodes, report["entries"]):
                    if node.tag != 0x81:
                        continue
                    artifacts = []
                    entry["artifacts"] = artifacts
                    code_format = entry.get("execUnit", {}).get("format", {}).get("value", 0)
                    for child in node.children:
                        # Only direct children of an executable-code wrapper have
                        # these meanings. Nested process-policy IDs may be identical.
                        if child.tag == 0x03:
                            code_count += 1
                            name = filename if code_count == 1 else f"{filename}_{code_count}"
                            raw_name = f"code_{name}"
                            with open(os.path.join(parsed_resource_dir, raw_name), "wb") as fd:
                                fd.write(child.data)
                            artifact = {
                                "kind": "code", "tlvOffset": child.offset,
                                "file": f"parsed_shellcode/{raw_name}",
                            }
                            artifacts.append(artifact)
                            if code_format == 0:
                                decoded = decrypt_shellcode(child.data, name, parsed_resource_dir)
                                if decoded is not None:
                                    artifact.update(decoded)
                        elif child.tag == 0x05:
                            config_count += 1
                            name = filename if config_count == 1 else f"{filename}_{config_count}"
                            path = parse_c2_config(child.data, name, parsed_resource_dir)
                            artifacts.append({"kind": "configuration", "tlvOffset": child.offset, "file": path})
            except OSError as exc:
                report["extractionError"] = str(exc)
                print(f"Error extracting configuration artifacts for {filename}: {exc}")
                success = False

        os.makedirs(os.path.dirname(config_report_path) or ".", exist_ok=True)
        with open(config_report_path, "w", encoding="utf-8") as fd:
            json.dump(report, fd, indent=2)
            fd.write("\n")
        print(f"Configuration report written to: {config_report_path}")
        return success
    finally:
        GLOBAL_RES_PARSER += 1


def extract_resource(exe_path, resource_id, resource_type_str):
    try:
        # Try to open as a PE file
        try:
            pe = pefile.PE(exe_path)
            
            # Convert string resource type to integer if needed
            resource_type = None
            if resource_type_str == 'TXT':
                resource_type = 10
            
            # Check if the file has a resource section
            if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
                # First try with the string type
                for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                    # Check both string and ID-based resources
                    if (hasattr(entry, 'name') and entry.name and 
                        hasattr(entry.name, 'string') and 
                        entry.name.string and 
                        entry.name.string.decode('utf-8', errors='ignore') == resource_type_str):
                        for entry_id in entry.directory.entries:
                            if entry_id.id == resource_id:
                                for language in entry_id.directory.entries:
                                    data_rva = language.data.struct.OffsetToData
                                    size = language.data.struct.Size
                                    data = pe.get_memory_mapped_image()[data_rva:data_rva+size]
                                    return data
                
                # Try with all resource types as fallback
                for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                    for entry_id in entry.directory.entries:
                        if entry_id.id == resource_id:
                            for language in entry_id.directory.entries:
                                data_rva = language.data.struct.OffsetToData
                                size = language.data.struct.Size
                                data = pe.get_memory_mapped_image()[data_rva:data_rva+size]
                                print(f"Found resource {resource_id} with type {entry.id}")
                                return data
            
            return None
            
        except pefile.PEFormatError:
            # If not a valid PE file, try to read it directly
            print(f"{os.path.basename(exe_path)} is not a valid PE file. Trying direct extraction...")
            
            # Read the entire file
            with open(exe_path, 'rb') as f:
                file_data = f.read()
                
                # Try to find decryptable patterns in the data
                # This is a simplified approach - we're treating the entire file as potentially encrypted data
                print(f"Treating entire file as potential encrypted data ({len(file_data)} bytes)")
                return file_data
                
    except Exception as e:
        print(f"Error extracting resource from {os.path.basename(exe_path)}: {e}")
        return None

def decrypt_resource(input_data):
    if len(input_data) % 2 != 0:
        print("Warning: Input data length is not even, padding with 'A'")
        input_data += b'A'
    
    output_size = len(input_data) // 2
    output_data = bytearray(output_size)
    
    for i in range(0, len(input_data), 2):
        first_byte = input_data[i]
        second_byte = input_data[i + 1]
        
        # Apply the decryption formula: (second_byte - 65) | (16 * (first_byte - 65))
        decrypted_byte = (second_byte - 65) | (16 * (first_byte - 65))
        output_data[i // 2] = decrypted_byte
    
    return output_data

def decrypt_env_payload(input_data, env_secret, iv=None):
    """Decrypt the raw AES-CBC payload produced by the resource decoder."""
    block_size = algorithms.AES.block_size // 8
    if iv is None:
        iv = bytes(block_size)
    if len(iv) != block_size:
        raise ValueError("The AES-CBC IV must be exactly 16 bytes")
    if not input_data or len(input_data) % block_size:
        raise ValueError("The AES-CBC payload must be a non-empty multiple of 16 bytes")

    # Tuoni normalizes EnvSecret values before hashing their UTF-16LE bytes.
    key = hashlib.sha256((env_secret.lower() + "_").encode("utf-16le")).digest()
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    plaintext = decryptor.update(bytes(input_data)) + decryptor.finalize()
    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    try:
        return unpadder.update(plaintext) + unpadder.finalize()
    except ValueError as e:
        raise ValueError("Invalid AES-CBC padding; check --env-secret and --iv") from e

def parse_iv(value):
    if not re.fullmatch(r"[0-9a-fA-F]{32}", value):
        raise argparse.ArgumentTypeError("IV must be exactly 32 hexadecimal characters (16 bytes)")
    return bytes.fromhex(value)

def find_byte_pattern(data):
    # Define the pattern to search for
    pattern = bytes([0x96, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55])
    
    # Find the pattern in the data
    offset = data.find(pattern)
    
    if offset == -1:
        print("Pattern not found in the data.")
        return None
    
    print(f"Pattern found at offset: {offset} (0x{offset:X})")
    return offset

def find_network_indicators(data):
    # Convert bytearray to string (assuming ASCII/UTF-8 encoding)
    # We'll use errors='replace' to handle non-printable characters
    data_str = data.decode('utf-8', errors='replace')
    
    # Regular expression patterns
    patterns = {
        # IPv4 pattern
        'ipv4': r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b',
        
        # IPv6 pattern (handles various IPv6 formats)
        'ipv6': r'(?:^|[^\w:])(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:(?:(?::[0-9a-fA-F]{1,4}){1,6})|:(?:(?::[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(?::[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(?:ffff(?::0{1,4}){0,1}:){0,1}(?:(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9])|(?:[0-9a-fA-F]{1,4}:){1,4}:(?:(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9]))',
        
        # URL pattern (matches common URL formats)
        'url': r'(?:https?://|www\.)[a-zA-Z0-9][a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}(?:/[a-zA-Z0-9\-._~:/?#[\]@!$&\'()*+,;=]*)?|[a-zA-Z0-9][a-zA-Z0-9\-]*\.[a-zA-Z0-9][a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}',
        
        # Domain pattern (simplified, might need adjustment based on your needs)
        'domain': r'\b[a-zA-Z0-9][a-zA-Z0-9\-\.]*\.[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}\b'
    }
    
    results = {}
    
    for indicator_type, pattern in patterns.items():
        matches = re.findall(pattern, data_str)
        if matches:
            results[indicator_type] = list(set(matches))

    return results

def process_file(exe_path, resource_id, resource_type, output_dir=None, env_secret=None, iv=None):
    print(f"\n{'='*50}")
    print(f"Processing: {exe_path}")
    print(f"{'='*50}")
    
    if not os.path.exists(exe_path):
        print(f"Error: File {exe_path} not found.")
        return False
    
    try:
        # Skip files that are too small (less than 10 bytes)
        file_size = os.path.getsize(exe_path)
        if file_size < 10:
            print(f"Skipping {os.path.basename(exe_path)}: File too small ({file_size} bytes)")
            return False
        
        # Create the output directories beside the input unless --output is set.
        base_dir = output_dir or os.path.dirname(exe_path) or "."
        encrypted_dir = os.path.join(base_dir, "encrypted_res")
        decrypted_dir = os.path.join(base_dir, "decrypted_res")
        iocs_dir = os.path.join(base_dir, "IoCs")
        parsed_resource_dir = os.path.join(base_dir, "parsed_shellcode")
        parsed_config_dir = os.path.join(base_dir, "parsed_config")
        for directory in (encrypted_dir, decrypted_dir, iocs_dir, parsed_resource_dir, parsed_config_dir):
            os.makedirs(directory, exist_ok=True)

        filename_base = os.path.basename(exe_path)
        encrypted_res_name = os.path.join(encrypted_dir, f"{filename_base}.bin")
        decrypted_res_name = os.path.join(decrypted_dir, f"{filename_base}.bin")
        indicators_name = os.path.join(iocs_dir, f"{filename_base}.txt")
        config_report_name = os.path.join(parsed_config_dir, f"{filename_base}.json")
        
        # Extract the resource
        print(f"Attempting to extract data from {os.path.basename(exe_path)}...")
        resource_data = extract_resource(exe_path, resource_id, resource_type)
        
        if not resource_data:
            print(f"Error: Could not extract data from {os.path.basename(exe_path)}.")
            return False
        
        # Write the original (encrypted) data
        with open(encrypted_res_name, "wb") as f:
            f.write(resource_data)
        
        print(f"Original data size: {len(resource_data)} bytes")
        print(f"Written to: {encrypted_res_name}")
        
        # Try to decrypt the data
        try:
            decrypted_data = decrypt_resource(resource_data)
            if env_secret is not None:
                print("Decrypting the environment-protected payload with AES-256-CBC...")
                decrypted_data = decrypt_env_payload(decrypted_data, env_secret, iv)
            
            # Write the decrypted data
            with open(decrypted_res_name, "wb") as f:
                f.write(decrypted_data)
            
            print(f"Decrypted data size: {len(decrypted_data)} bytes")
            print(f"Written to: {decrypted_res_name}")
            
            # Try to find the byte pattern
            config_offset = find_byte_pattern(decrypted_data)
            
            if config_offset is not None:
                # Extract everything after the offset
                config = decrypted_data[config_offset:]
                
                # Extract and write indicators to file
                results = find_network_indicators(config)
                if results:
                    with open(indicators_name, "w") as f:
                        f.write(f"Network indicators found in {os.path.basename(exe_path)}:\n\n")
                        for indicator_type, matches in results.items():
                            f.write(f"\n{indicator_type.upper()} indicators found ({len(matches)}):\n")
                            for match in matches:
                                f.write(f"{match}\n")
                    
                    # Print results
                    print("\nNetwork indicators found:")
                    for indicator_type, matches in results.items():
                        print(f"\n{indicator_type.upper()} indicators found ({len(matches)}):")
                        for i, match in enumerate(matches, 1):
                            print(f"{match}")
                    print(f"\nIndicators written to: {indicators_name}")
                else:
                    print("No network indicators found in the decrypted data.")
            else:
                # Even if pattern not found, still try to find network indicators in the entire decrypted data
                print("Standard pattern not found, scanning entire decrypted data for indicators...")
                results = find_network_indicators(decrypted_data)
                if results:
                    with open(indicators_name, "w") as f:
                        f.write(f"Network indicators found in {os.path.basename(exe_path)} (full scan):\n\n")
                        for indicator_type, matches in results.items():
                            f.write(f"\n{indicator_type.upper()} indicators found ({len(matches)}):\n")
                            for match in matches:
                                f.write(f"{match}\n")
                    
                    print("\nNetwork indicators found (full scan):")
                    for indicator_type, matches in results.items():
                        print(f"\n{indicator_type.upper()} indicators found ({len(matches)}):")
                        for i, match in enumerate(matches, 1):
                            print(f"{match}")
                    print(f"\nIndicators written to: {indicators_name}")
                else:
                    print("No network indicators found in the entire decrypted data.")
                
        except Exception as e:
            print(f"Error during decryption or analysis: {e}")
            print("The file was extracted but could not be properly decrypted or analyzed.")
            return False
        
        
        return parse_resource(filename_base, decrypted_data, parsed_resource_dir, config_report_name)
    
    except Exception as e:
        print(f"Error processing {os.path.basename(exe_path)}: {e}")
        return False

def main(argv=None):
    parser = argparse.ArgumentParser(description="Extract Tuoni resources, configuration, and network indicators.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("exe_path", nargs="?", help="Path to a PE file or encoded resource")
    source.add_argument("--dir", dest="dir_path", metavar="DIRECTORY", help="Process all files in a directory")
    parser.add_argument("--output", metavar="DIRECTORY", help="Directory for extracted data")
    parser.add_argument("--env-secret", metavar="VALUE", help="EnvSecret value used to decrypt the payload after resource decoding")
    parser.add_argument("--iv", type=parse_iv, metavar="HEX", help="AES-CBC IV as 32 hex characters (default: all zeroes)")
    args = parser.parse_args(argv)
    if args.iv is not None and args.env_secret is None:
        parser.error("--iv requires --env-secret")
    
    resource_id = 104
    resource_type = 'TXT'
    
    # Check if processing a directory
    if args.dir_path is not None:
        dir_path = args.dir_path
        output_dir = args.output
        
        if not os.path.isdir(dir_path):
            parser.error(f"{dir_path} is not a valid directory")
        
        print(f"Scanning directory: {dir_path}")
        print(f"Output directory: {output_dir if output_dir else 'Subdirectories within scan directory'}")
        
        # Get all files in directory
        files = [os.path.join(dir_path, f) for f in os.listdir(dir_path) if os.path.isfile(os.path.join(dir_path, f))]
        
        print(f"Found {len(files)} files to process.")
        
        # Process each file
        success_count = 0
        for i, file_path in enumerate(files, 1):
            print(f"\nProcessing file {i}/{len(files)}: {os.path.basename(file_path)}")
            if process_file(file_path, resource_id, resource_type, output_dir, args.env_secret, args.iv):
                success_count += 1
        
        print(f"\nProcessing complete. Successfully processed {success_count} out of {len(files)} files.")
        return 0 if success_count == len(files) else 1
    
    else:
        # Process single file
        return 0 if process_file(args.exe_path, resource_id, resource_type, args.output, args.env_secret, args.iv) else 1

if __name__ == "__main__":
    sys.exit(main())
