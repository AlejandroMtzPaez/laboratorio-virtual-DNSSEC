# Laboratorio Virtual de Pruebas DNSSEC

Laboratorio aislado en Docker con **12 contenedores BIND 9** desplegados en la red privada `172.30.0.0/24` para evaluar la validación criptográfica de **DNSSEC**, contrastar algoritmos (`ECDSAP256SHA256` vs `RSASHA256`), probar negación de existencia (`NSEC` vs `NSEC3`) y simular fallos controlados bajo los RFCs vigentes.

Desarrollado para el bloque **Análisis de Criptografía y Seguridad (MA2005B)** en el Tecnológico de Monterrey, Campus Monterrey, con **NIC México** como Socio Formador.

## Arquitectura del Laboratorio

| Contenedor | IP | Rol / Zonas | Configuración DNSSEC |
| :--- | :--- | :--- | :--- |
| `dns_root` | `172.30.0.10` | Raíz (`.`) | ECDSA (Alg. 13) + NSEC3 (`-H 0`) |
| `dns_unsigned` | `172.30.0.20` | `unsigned.`, `u1`, `u2`, `u3.unsigned.` | Sin firmar |
| `dns_alpha` | `172.30.0.30` | `alpha.unsigned.` | Sin firmar |
| `dns_signed` | `172.30.0.40` | `signed.` | ECDSA + NSEC3 (`-H 0`) |
| `dns_beta` | `172.30.0.50` | `beta.signed.` | ECDSA + NSEC3 (`-H 0`) |
| `dns_gamma` | `172.30.0.60` | `gamma.signed.` | Sin firmar (delegación insegura) |
| `dns_delta` | `172.30.0.41` | `delta.signed.` | ECDSA + NSEC (vulnerable a *zone walking*) |
| `dns_epsilon` | `172.30.0.42` | `epsilon.signed.` | RSA (Alg. 8) + NSEC3 (`-H 0`) |
| `dns_zeta` | `172.30.0.43` | `zeta.signed.` | Sin firmar (delegación insegura) |
| `dns_test` | `172.30.0.70` | `test.`, `caduca.test.`, `sinds.test.`, `algoritmo.test.` | Padre firmado; 3 escenarios de fallo controlado |
| `dns_recursive1` | `172.30.0.100` | Recursivo no validador | `dnssec-validation no` |
| `dns_recursive2` | `172.30.0.101` | Recursivo validador | `dnssec-validation yes` + *trust anchor* raíz |

### Escenarios de fallo controlado (`test.`)
* **`caduca.test.`**: Firmas expiradas. `.100` entrega la IP (`NOERROR`), mientras `.101` bloquea la respuesta (`SERVFAIL` + `EDE: 7 Signature Expired`).
* **`sinds.test.`**: Zona firmada sin registro `DS` en el padre. `.101` responde `NOERROR` pero sin bandera `ad` (`AD=0`).
* **`algoritmo.test.`**: Firmada con `RSAMD5` (Alg. 1, prohibido por RFC 8624). `.101` reporta `EDE: 1 Unsupported DNSKEY Algorithm` y degrada la respuesta (`AD=0`).

## Requisitos
* Docker y Docker Compose
* Python 3 y `dnspython`: `pip install -r requirements.txt`
* `dnsutils` (`dig`) para consultas manuales

## Uso rápido

1. **Levantar los 12 contenedores:**

    docker compose up -d
    docker ps --format "table {{.Names}}\t{{.Status}}"

2. **Probar validación y contrastes con `dig`:**

    # Validación correcta y tamaño (ECDSA vs RSA)
    dig @172.30.0.100 www.delta.signed +dnssec
    dig @172.30.0.101 www.delta.signed +dnssec
    dig @172.30.0.101 www.epsilon.signed +dnssec

    # Fallos controlados
    dig @172.30.0.100 www.caduca.test +dnssec
    dig @172.30.0.101 www.caduca.test +dnssec
    dig @172.30.0.101 www.sinds.test +dnssec
    dig @172.30.0.101 www.algoritmo.test +dnssec

3. **Ejecutar la auditoría automatizada y prueba de *zone walking*:**

    python3 auditor_dnssec.py

4. **Detener el laboratorio:**

    docker compose down

> **Nota sobre llaves privadas:** Por buenas prácticas de seguridad, los archivos `*.private` están excluidos del repositorio mediante `.gitignore`. Las zonas firmadas (`*.signed`) y las llaves públicas (`*.key`) se conservan para permitir el despliegue inmediato y reproducible del laboratorio.
