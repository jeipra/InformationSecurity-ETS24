"""CMS encoding for detached PDF signatures; RSA operations are supplied by pdf_sign."""
import hashlib
from datetime import datetime, timezone
from asn1crypto import cms, x509, keys, algos


def build_cms(key, digest, signer_name, sign_digest):
    spki_der = key.publickey().export_key(format='DER')
    spki = keys.PublicKeyInfo.load(spki_der)
    name = x509.Name.build({'common_name': signer_name})
    serial = int.from_bytes(hashlib.sha256(spki_der).digest()[:19], 'big') or 1
    algorithm = algos.SignedDigestAlgorithm({'algorithm': 'sha256_rsa'})
    tbs = x509.TbsCertificate({
        'version': 'v3', 'serial_number': serial, 'signature': algorithm,
        'issuer': name, 'subject': name,
        'validity': {
            'not_before': x509.Time({'utc_time': datetime(2025, 1, 1, tzinfo=timezone.utc)}),
            'not_after': x509.Time({'utc_time': datetime(2045, 1, 1, tzinfo=timezone.utc)}),
        },
        'subject_public_key_info': spki,
        'extensions': [
            {'extn_id': 'basic_constraints', 'critical': True, 'extn_value': {'ca': False}},
            {'extn_id': 'key_usage', 'critical': True, 'extn_value': {'digital_signature', 'non_repudiation'}},
        ],
    })
    cert = x509.Certificate({'tbs_certificate': tbs, 'signature_algorithm': algorithm,
        'signature_value': sign_digest(key, hashlib.sha256(tbs.dump()).digest())})
    # CMS permits a direct signature over detached data without signed attributes.
    signer = cms.SignerInfo({
        'version': 'v1', 'sid': {'issuer_and_serial_number': {'issuer': name, 'serial_number': serial}},
        'digest_algorithm': {'algorithm': 'sha256'},
        'signature_algorithm': {'algorithm': 'sha256_rsa'},
        'signature': sign_digest(key, digest),
    })
    return cms.ContentInfo({'content_type': 'signed_data', 'content': {
        'version': 'v1', 'digest_algorithms': [{'algorithm': 'sha256'}],
        'encap_content_info': {'content_type': 'data'},
        'certificates': [cert], 'signer_infos': [signer],
    }}).dump()


def parse_cms(raw):
    """Read only the supported detached CMS profile, excluding zero padding."""
    if len(raw) < 2 or raw[0] != 0x30:
        raise ValueError('CMS must be a DER sequence')
    n = raw[1]
    if n < 128:
        end = 2 + n
    else:
        count = n & 127
        if not 1 <= count <= 4 or len(raw) < 2 + count:
            raise ValueError('Invalid DER length')
        end = 2 + count + int.from_bytes(raw[2:2+count], 'big')
    if end > len(raw) or any(raw[end:]):
        raise ValueError('Invalid CMS padding')
    obj = cms.ContentInfo.load(raw[:end], strict=True)
    if obj['content_type'].native != 'signed_data':
        raise ValueError('Not SignedData')
    sd = obj['content']
    enc = sd['encap_content_info']
    if enc['content_type'].native != 'data' or enc['content'].native is not None:
        raise ValueError('Expected detached data')
    if len(sd['signer_infos']) != 1 or len(sd['certificates']) != 1:
        raise ValueError('Expected one signer and certificate')
    si = sd['signer_infos'][0]
    cert = sd['certificates'][0].chosen
    if si['sid'].name != 'issuer_and_serial_number':
        raise ValueError('Unsupported signer identifier')
    sid = si['sid'].chosen
    if sid['issuer'].dump() != cert.issuer.dump() or sid['serial_number'].native != cert.serial_number:
        raise ValueError('Certificate mismatch')
    if si['digest_algorithm']['algorithm'].native != 'sha256' or si['signature_algorithm']['algorithm'].native != 'sha256_rsa':
        raise ValueError('Unsupported algorithm')
    if si['signed_attrs'].native is not None:
        raise ValueError('Unsupported signed attributes')
    spki = cert['tbs_certificate']['subject_public_key_info'].dump()
    return hashlib.sha256(spki).hexdigest(), si['signature'].native
