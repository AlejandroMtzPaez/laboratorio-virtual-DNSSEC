#!/usr/bin/env python3
import time
from datetime import datetime, timezone
import dns.message
import dns.query
import dns.rdatatype
import dns.name
import dns.dnssec
import dns.flags
import dns.rcode

# Mapa del arbol DNS: dominio -> (ip_autoritativo, padre)
arbol = {
    ".": ("172.30.0.10", None),
    "unsigned": ("172.30.0.20", "."),
    "alpha.unsigned": ("172.30.0.30", "unsigned"),
    "u1.unsigned": ("172.30.0.20", "unsigned"),
    "u2.unsigned": ("172.30.0.20", "unsigned"),
    "u3.unsigned": ("172.30.0.20", "unsigned"),
    "signed": ("172.30.0.40", "."),
    "beta.signed": ("172.30.0.50", "signed"),
    "gamma.signed": ("172.30.0.60", "signed"),
    "delta.signed": ("172.30.0.41", "signed"),
    "epsilon.signed": ("172.30.0.42", "signed"),
    "zeta.signed": ("172.30.0.43", "signed"),
    "test": ("172.30.0.70", "."),
    "caduca.test": ("172.30.0.70", "test"),
    "sinds.test": ("172.30.0.70", "test"),
    "algoritmo.test": ("172.30.0.70", "test"),
}

# Algoritmos DNSSEC vigentes segun RFC 8624
algs_validos = {
    8: "RSASHA256",
    10: "RSASHA512",
    13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384",
    15: "ED25519",
    16: "ED448",
}

digests = {1: "SHA1", 2: "SHA256", 4: "SHA384"}


def consultar(nombre, tipo, servidor):
    q = dns.message.make_query(nombre, tipo, want_dnssec=True, payload=4096)
    inicio = time.perf_counter()
    resp = dns.query.udp(q, servidor, timeout=3)
    if resp.flags & dns.flags.TC:
        resp = dns.query.tcp(q, servidor, timeout=3)
    ms = (time.perf_counter() - inicio) * 1000
    tam = len(resp.to_wire())
    return resp, ms, tam


def extraer_rrset(respuesta, tipo):
    for rrset in respuesta.answer:
        if rrset.rdtype == tipo:
            return rrset
    return None


def extraer_rrsig(respuesta, tipo_cubierto):
    for rrset in respuesta.answer:
        if rrset.rdtype == dns.rdatatype.RRSIG and rrset.covers == tipo_cubierto:
            return rrset
    return None


def auditar_dominio(dominio, estado_padres):
    ip_auth, padre = arbol[dominio]
    print(f"\n--- {dominio} ({ip_auth}) ---")

    # 1. Revisar DNSKEY
    resp_key, _, _ = consultar(dominio, "DNSKEY", ip_auth)
    key_rrset = extraer_rrset(resp_key, dns.rdatatype.DNSKEY)
    sig_key = extraer_rrsig(resp_key, dns.rdatatype.DNSKEY)

    claves_zona = {}
    ksks = []
    alg_invalido = False

    if key_rrset:
        print(f"DNSKEY (TTL {key_rrset.ttl}s):")
        for k in key_rrset:
            tag = dns.dnssec.key_id(k)
            alg = algs_validos.get(k.algorithm, f"NO_AUTORIZADO({k.algorithm})")
            if k.algorithm not in algs_validos:
                alg_invalido = True

            if k.flags == 257:
                uso = "KSK - firma llaves DNSKEY"
                ksks.append(k)
            elif k.flags == 256:
                uso = "ZSK - firma registros de zona"
            else:
                uso = f"Flags {k.flags}"

            claves_zona[tag] = uso
            estado_clave = "Invalida (RFC 8624)" if k.algorithm not in algs_validos else "Valida"
            print(f"  tag={tag} | {uso} | alg={alg} | estado={estado_clave}")
    else:
        print("DNSKEY: no presenta (zona sin firmar)")

    # 2. Revisar SOA / A y firmas RRSIG
    q_hoja = dominio if dominio in (".", "unsigned", "signed", "test") else f"www.{dominio}"
    tipo_hoja = "SOA" if dominio in (".", "unsigned", "signed", "test") else "A"
    resp_hoja, _, _ = consultar(q_hoja, tipo_hoja, ip_auth)

    rrset_hoja = extraer_rrset(resp_hoja, dns.rdatatype.from_text(tipo_hoja))
    sig_hoja = extraer_rrsig(resp_hoja, dns.rdatatype.from_text(tipo_hoja))

    if rrset_hoja:
        print(f"Registro {tipo_hoja} ({q_hoja}): TTL {rrset_hoja.ttl}s")

    ahora = time.time()
    firma_expirada = False
    todas_sigs = []
    if sig_key:
        todas_sigs.append(("DNSKEY", sig_key))
    if sig_hoja:
        todas_sigs.append((tipo_hoja, sig_hoja))

    for nombre_tipo, rrset_sig in todas_sigs:
        print(f"RRSIG({nombre_tipo}) (TTL {rrset_sig.ttl}s):")
        for s in rrset_sig:
            f_ini = datetime.fromtimestamp(s.inception, timezone.utc).strftime("%Y-%m-%d %H:%M")
            f_fin = datetime.fromtimestamp(s.expiration, timezone.utc).strftime("%Y-%m-%d %H:%M")
            vigente = s.inception <= ahora <= s.expiration
            if not vigente:
                firma_expirada = True
            estado_sig = "Vigente" if vigente else "Expirada"
            rol_firmante = claves_zona.get(s.key_tag, "Clave desconocida")
            print(f"  key_tag={s.key_tag} ({rol_firmante}) | autor={s.signer} | {f_ini} a {f_fin} UTC -> {estado_sig}")

    # Validacion criptografica local de firmas
    firma_valida = False
    if key_rrset and rrset_hoja and sig_hoja and not alg_invalido:
        try:
            keyring = {dns.name.from_text(dominio): key_rrset}
            dns.dnssec.validate(rrset_hoja, sig_hoja, keyring)
            if sig_key:
                dns.dnssec.validate(key_rrset, sig_key, keyring)
            firma_valida = True
            print("Validacion de firmas: OK")
        except Exception as err:
            print(f"Validacion de firmas: FALLO ({type(err).__name__})")
    elif key_rrset:
        print("Validacion de firmas: FALLO (algoritmo no autorizado o firma faltante)")

    # 3. Revisar NSEC / NSEC3 / NSEC3PARAM
    inexistente = "noexiste-prueba." if dominio == "." else f"noexiste-prueba.{dominio}"
    resp_nx, _, _ = consultar(inexistente, "A", ip_auth)
    negacion = "Sin negacion autenticada"
    for rrset in resp_nx.authority:
        if rrset.rdtype == dns.rdatatype.NSEC:
            negacion = f"NSEC (siguiente: {rrset[0].next}, TTL {rrset.ttl}s)"
        elif rrset.rdtype == dns.rdatatype.NSEC3:
            r = rrset[0]
            negacion = f"NSEC3 (alg={r.algorithm}, iteraciones={r.iterations}, TTL {rrset.ttl}s)"

    resp_n3p, _, _ = consultar(dominio, "NSEC3PARAM", ip_auth)
    n3p = extraer_rrset(resp_n3p, dns.rdatatype.NSEC3PARAM)
    texto_n3p = f"si (TTL {n3p.ttl}s)" if n3p else "no"
    print(f"Negacion: {negacion} | NSEC3PARAM: {texto_n3p}")

    # 4. Verificar DS en el padre y continuidad de cadena
    ds_ok = False
    tiene_ds = False
    if padre is None:
        ds_ok = True
    else:
        ip_padre, _ = arbol[padre]
        resp_ds, _, _ = consultar(dominio, "DS", ip_padre)
        ds_rrset = extraer_rrset(resp_ds, dns.rdatatype.DS)
        if not ds_rrset:
            print(f"DS en '{padre}': ausente (delegacion insegura o cadena rota)")
        else:
            tiene_ds = True
            print(f"DS en '{padre}' (TTL {ds_rrset.ttl}s):")
            for ds in ds_rrset:
                d_alg = digests.get(ds.digest_type)
                for k in ksks:
                    if d_alg and k.algorithm == ds.algorithm and ds.algorithm in algs_validos:
                        calculado = dns.dnssec.make_ds(dns.name.from_text(dominio), k, d_alg)
                        if calculado.digest == ds.digest:
                            ds_ok = True
                            print(f"  tag={ds.key_tag} alg={ds.algorithm} digest={d_alg} -> coincide con KSK")
            if not ds_ok:
                print("  DS no coincide con KSK valida o usa algoritmo prohibido")

    cadena_integra = False
    if padre is None:
        cadena_integra = firma_valida
    else:
        cadena_integra = estado_padres[padre] and ds_ok and firma_valida

    # 5. Consultar en ambos recursivos (.100 sin validar vs .101 validador)
    r100, ms100, b100 = consultar(q_hoja, tipo_hoja, "172.30.0.100")
    r101, ms101, b101 = consultar(q_hoja, tipo_hoja, "172.30.0.101")
    ad101 = bool(r101.flags & dns.flags.AD)
    rc100 = dns.rcode.to_text(r100.rcode())
    rc101 = dns.rcode.to_text(r101.rcode())
    print(f"Recursivos ({q_hoja}): .100={rc100} ({ms100:.2f}ms, {b100}B) | .101={rc101} AD={ad101} ({ms101:.2f}ms, {b101}B)")

    return {
        "firmado": bool(key_rrset),
        "tiene_ds": tiene_ds,
        "ds_ok": ds_ok,
        "firma_valida": firma_valida,
        "expirada": firma_expirada,
        "alg_malo": alg_invalido,
        "cadena_integra": cadena_integra,
        "rc100": rc100,
        "rc101": rc101,
        "ad101": ad101,
        "ms100": ms100,
        "ms101": ms101,
        "b100": b100,
        "b101": b101,
    }


def probar_zone_walking(dominio):
    ip_auth, _ = arbol[dominio]
    print(f"\n--- Prueba Zone Walking: {dominio} ({ip_auth}) ---")
    actual = f"0.{dominio}"
    encontrados = []

    for _ in range(15):
        resp, _, _ = consultar(actual, "A", ip_auth)
        hay_nsec3 = False
        siguiente = None

        for rrset in resp.authority:
            if rrset.rdtype == dns.rdatatype.NSEC3:
                hay_nsec3 = True
                print(f"  Bloqueado por NSEC3 (hash: {str(rrset.name).rstrip('.')})")
                return
            if rrset.rdtype == dns.rdatatype.NSEC:
                siguiente = str(rrset[0].next).rstrip(".")

        if not hay_nsec3 and siguiente is None:
            print("  La zona no devuelve registros NSEC/NSEC3.")
            return

        print(f"  NSEC expone -> {siguiente}")
        if siguiente == dominio or siguiente in encontrados:
            break
        encontrados.append(siguiente)
        etiqueta = siguiente.removesuffix(f".{dominio}")
        actual = f"{etiqueta}0.{dominio}"


def resumen_arbol(resultados):
    print("\n--- Arbol DNS y dependencias desde raiz ---")
    orden = [
        (".", 0),
        ("unsigned", 1), ("alpha.unsigned", 2), ("u1.unsigned", 2), ("u2.unsigned", 2), ("u3.unsigned", 2),
        ("signed", 1), ("beta.signed", 2), ("gamma.signed", 2), ("delta.signed", 2), ("epsilon.signed", 2), ("zeta.signed", 2),
        ("test", 1), ("caduca.test", 2), ("sinds.test", 2), ("algoritmo.test", 2),
    ]
    for dom, nivel in orden:
        r = resultados[dom]
        if not r["firmado"]:
            diag = "SIN FIRMAR"
        elif r["expirada"]:
            diag = f"FALLO RFC: firma expirada (.101={r['rc101']})"
        elif r["alg_malo"]:
            diag = f"FALLO RFC 8624: algoritmo prohibido (.101={r['rc101']}, AD={r['ad101']})"
        elif dom != "." and not r["tiene_ds"]:
            diag = f"CADENA ROTA: falta DS en padre (.101={r['rc101']}, AD={r['ad101']})"
        elif r["cadena_integra"] and r["ad101"]:
            diag = "CUMPLE RFC (cadena integra, AD=True)"
        else:
            diag = f"NO VALIDA (.101={r['rc101']}, AD={r['ad101']})"

        sangria = "  " * nivel + ("|- " if nivel > 0 else "")
        etiqueta = ". (raiz)" if dom == "." else dom
        print(f"{sangria}{etiqueta:<18} -> {diag}")

    print("\n--- Tabla de metricas (.100 vs .101) ---")
    print(f"{'Dominio':<17} {'100_Resp':<9} {'100_ms':>7} {'100_B':>6} | {'101_Resp':<9} {'AD':<6} {'101_ms':>7} {'101_B':>6}")
    for dom, _ in orden:
        r = resultados[dom]
        print(f"{dom:<17} {r['rc100']:<9} {r['ms100']:>7.2f} {r['b100']:>6} | "
              f"{r['rc101']:<9} {str(r['ad101']):<6} {r['ms101']:>7.2f} {r['b101']:>6}")


if __name__ == "__main__":
    estado = {}
    for dom in arbol:
        estado[dom] = auditar_dominio(dom, estado)

    probar_zone_walking("delta.signed")
    probar_zone_walking("epsilon.signed")
    resumen_arbol(estado)
