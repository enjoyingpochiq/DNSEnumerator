# DNSEnumerator

Enumeración DNS de principio a fin en una sola pasada: fuentes pasivas, registros, transferencia de zona, fuerza bruta de subdominios, posibles takeovers y barrido inverso. Pensada para laboratorios como Hack The Box y para auditorías con autorización.

## Qué hace

Va por fases y enseña lo que encuentra en la consola, con tablas:

| Fase | Qué comprueba |
|---|---|
| 0 | Subdominios en fuentes pasivas: crt.sh y HackerTarget |
| 1 | Registros NS, MX, SOA, TXT, A y AAAA |
| 2 | Versión del servidor (`version.bind`) |
| 2.3 | Cache snooping: pregunta sin recursión por dominios de SaaS habituales (Slack, GitHub, Okta, Office…) para saber si alguien de la red los ha resuelto hace poco |
| 2.5 | Zone walking: si la zona usa NSEC, saca el siguiente nombre de la zona |
| 2.8 | Registros SRV de servicios internos: LDAP, Kerberos, catálogo global, SIP y Autodiscover |
| 3 | Transferencia de zona (AXFR). Si funciona, la intenta también en cada subzona |
| 4 | Si la transferencia falla, fuerza bruta de subdominios (A, AAAA y CNAME, 50 hilos) y después sobre cada subdominio encontrado. Si detecta un comodín, la cancela |
| 4.5 | Mutaciones de lo encontrado: `-dev`, `-test`, `-staging`, `-api`, `-admin`… |
| 5 | CNAME que apuntan a servicios con riesgo de takeover (S3, GitHub Pages, Heroku, Azure…), para revisarlos a mano |
| 6 | Barrido PTR de las /24 de las IP encontradas, sin las que son de un CDN o un WAF |
| 7 | Exporta todo a `recon_<dominio>.json`, pensado para cargarlo en Neo4j |

## Instalación

```bash
git clone https://github.com/enjoyingpochiq/DNSEnumerator.git
cd DNSEnumerator
python3 -m venv .venv && source .venv/bin/activate
pip install dnspython requests rich
```

## Uso

```bash
python3 dns_enum.py <dominio> <servidor DNS> [-w diccionario] [-e]
```

- `dominio`: el dominio objetivo.
- `servidor DNS`: la IP del servidor al que se pregunta. En Hack The Box, la de la máquina; en un dominio real, uno de sus servidores autoritativos.
- `-w`: diccionario para la fuerza bruta y las mutaciones. Sin él se hace todo lo demás.
- `-e`: modo evasivo. Reparte la fuerza bruta y las mutaciones entre resolvers públicos (Google, Cloudflare, Quad9, OpenDNS…). No sirve para dominios internos como los de Hack The Box.

Por ejemplo, en un laboratorio:

```bash
python3 dns_enum.py inlanefreight.htb 10.129.14.128 -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt
```

La fase 0 consulta crt.sh y HackerTarget, así que el dominio objetivo sale a servicios de terceros. Tenlo en cuenta si la auditoría pide discreción.

## `dns_notifiy_test.py`

Comprueba si un servidor secundario acepta un NOTIFY falsificado en nombre del primario, lo que le hace consultar al primario para refrescar la zona. Usa Scapy y necesita root. Las IP y el dominio se cambian dentro del script, y la reacción se ve con tcpdump o Wireshark (los pasos previos están en los comentarios del propio script). Solo para tu laboratorio.

## Aviso

Úsala solo contra dominios y servidores para los que tengas autorización.

## Licencia

[MIT](LICENSE)
