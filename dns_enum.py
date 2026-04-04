import dns.resolver
import dns.query
import dns.zone
import dns.exception
import dns.reversename
import dns.message
import sys
import os
import random
import string
import concurrent.futures
import json
import requests
import argparse 
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress

console = Console()

class DNSEnumerator:
    def __init__(self, domain, dns_server, evasive=False):
        self.domain = domain
        self.dns_server = dns_server
        self.evasive = evasive
        
        # Estructuras de datos
        self.a_records = []       
        self.aaaa_records = []    
        self.cname_records = []   
        self.ptr_records = []     
        self.srv_records = []     
        self.cache_snooping_records = [] 
        
        self.found_subdomains = set() 
        self.discovered_ips = set()
        self.cdn_ips = set() 
        
        # Resolvers y firmas
        self.public_resolvers = [
            '8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', 
            '9.9.9.9', '149.112.112.112', '208.67.222.222', 
            '208.67.220.220', '8.26.56.26', '8.20.247.20' 
        ]
        self.cdn_signatures = ['cloudflare', 'akamai', 'cloudfront', 'fastly', 'incapsula', 'sucuri', 'imperva', 'trafficmanager', 'awsglobalaccelerator']
        
        # Resolver principal
        self.resolver = dns.resolver.Resolver(configure=False)
        self.resolver.nameservers = [self.dns_server]
        self.resolver.timeout = 3
        self.resolver.lifetime = 3

    def print_header(self):
        modo = "[bold red]Modo Evasivo (Resolvers Públicos)[/bold red]" if self.evasive else "[bold green]Modo Local/HTB (Resolver Objetivo)[/bold green]"
        console.print(Panel(f"[bold blue]Enumeración DNS Avanzada (Ciberinteligencia)[/bold blue]\nObjetivo: [bold cyan]{self.domain}[/bold cyan] | Servidor: [bold yellow]{self.dns_server}[/bold yellow]\n{modo}", expand=False))

    def passive_recon_all(self):
        console.print("\n[bold cyan][*] Fase 0: Inteligencia Pasiva Redundante (OSINT)[/bold cyan]")
        nuevos_subs = set()
        
        try:
            console.print("[dim]- Consultando crt.sh...[/dim]")
            res = requests.get(f"https://crt.sh/?q=%.{self.domain}&output=json", timeout=10)
            if res.status_code == 200:
                for item in res.json():
                    for name in item['name_value'].split('\n'):
                        clean_name = name.replace('*.', '').lower()
                        if clean_name != self.domain and clean_name.endswith(self.domain): nuevos_subs.add(clean_name)
        except: pass

        try:
            console.print("[dim]- Consultando HackerTarget...[/dim]")
            res = requests.get(f"https://api.hackertarget.com/hostsearch/?q={self.domain}", timeout=10)
            if res.status_code == 200 and "error" not in res.text:
                for line in res.text.split('\n'):
                    if ',' in line:
                        sub = line.split(',')[0].lower()
                        if sub.endswith(self.domain) and sub != self.domain: nuevos_subs.add(sub)
        except: pass

        if nuevos_subs:
            console.print(f"[bold green][V] ¡Se encontraron {len(nuevos_subs)} subdominios pasivamente![/bold green]")
            for s in nuevos_subs: self.found_subdomains.add(s)
        else:
            console.print("[yellow][-] No se encontraron resultados pasivos o las APIs están saturadas.[/yellow]")

    def basic_recon(self):
        console.print("\n[bold cyan][*] Fase 1: Reconocimiento Básico[/bold cyan]")
        record_types = ['NS', 'MX', 'SOA', 'TXT', 'A', 'AAAA']
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Tipo", width=10)
        table.add_column("Resultado")

        for rtype in record_types:
            try:
                answers = self.resolver.resolve(self.domain, rtype)
                for rdata in answers:
                    table.add_row(rtype, str(rdata))
                    if rtype == 'A': self.a_records.append({"fqdn": self.domain, "ip": str(rdata)})
                    elif rtype == 'AAAA': self.aaaa_records.append({"fqdn": self.domain, "ipv6": str(rdata)})
            except: pass
        console.print(table)

    def fingerprint_server(self):
        console.print("\n[bold cyan][*] Fase 2: Fingerprinting (Versión BIND)[/bold cyan]")
        try:
            request = dns.message.make_query('version.bind', 'TXT', 'CH')
            response = dns.query.udp(request, self.dns_server, timeout=3)
            if response.answer:
                for answer in response.answer: console.print(f"[bold green][+] Versión detectada:[/bold green] {answer.to_text()}")
            else: console.print("[yellow][-] El servidor ocultó su versión.[/yellow]")
        except: console.print("[red][!] Consulta de versión fallida.[/red]")

    def dns_cache_snooping(self):
        console.print("\n[bold cyan][*] Fase 2.3: DNS Cache Snooping (Espionaje Corporativo)[/bold cyan]")
        targets = ['slack.com', 'github.com', 'atlassian.net', 'salesforce.com', 'zoom.us', 'aws.amazon.com', 'office.com', 'okta.com']
        snooped = []
        for t in targets:
            try:
                req = dns.message.make_query(t, dns.rdatatype.A)
                req.flags ^= dns.flags.RD 
                res = dns.query.udp(req, self.dns_server, timeout=2)
                if len(res.answer) > 0:
                    snooped.append(t)
                    self.cache_snooping_records.append(t)
            except: pass

        if snooped:
            console.print("[bold red][!] VULNERABLE A CACHE SNOOPING. Actividad reciente hacia:[/bold red]")
            for s in snooped: console.print(f"  [+] {s}")
        else: console.print("[green][V] El servidor no filtra caché corporativa.[/green]")

    def check_dnssec_zone_walking(self):
        console.print("\n[bold cyan][*] Fase 2.5: Comprobando vulnerabilidad DNSSEC (Zone Walking)[/bold cyan]")
        fake_domain = f"00000_fake_test.{self.domain}"
        request = dns.message.make_query(fake_domain, dns.rdatatype.A, want_dnssec=True)
        try:
            response = dns.query.udp(request, self.dns_server, timeout=3)
            nsec_found = False
            for authority in response.authority:
                if authority.rdtype == dns.rdatatype.NSEC:
                    nsec_found = True
                    for rdata in authority:
                        console.print(f"[bold red][!] ¡VULNERABLE A ZONE WALKING! Siguiente dominio filtrado:[/bold red] {rdata.next.to_text()}")
            if not nsec_found: console.print("[green][V] No vulnerable a Zone Walking NSEC.[/green]")
        except: console.print("[dim]No se pudo comprobar DNSSEC.[/dim]")

    def enum_srv_records(self):
        console.print("\n[bold cyan][*] Fase 2.8: Enumeración de Servicios Internos (SRV)[/bold cyan]")
        common_srv = ['_ldap._tcp', '_kerberos._tcp', '_kerberos._udp', '_gc._tcp', '_sip._tcp', '_sip._udp', '_autodiscover._tcp']
        found_srv = False
        table = Table(show_header=True, header_style="bold yellow")
        table.add_column("Servicio"); table.add_column("Apunta a"); table.add_column("Puerto")

        for srv in common_srv:
            target_srv = f"{srv}.{self.domain}"
            try:
                answers = self.resolver.resolve(target_srv, 'SRV')
                for rdata in answers:
                    table.add_row(srv, str(rdata.target), str(rdata.port))
                    self.srv_records.append({"service": target_srv, "target": str(rdata.target), "port": rdata.port})
                    self.found_subdomains.add(str(rdata.target).rstrip('.'))
                    found_srv = True
            except: pass
        if found_srv: console.print(table)
        else: console.print("[dim]No se descubrieron registros SRV públicos críticos.[/dim]")

    def is_cdn(self, target_string):
        return any(cdn in target_string.lower() for cdn in self.cdn_signatures)

    def resolve_cname_chain(self, fqdn):
        chain = []
        current = fqdn
        depth = 0
        while depth < 5:
            try:
                ans = self.resolver.resolve(current, 'CNAME')
                target = str(ans[0])
                chain.append(target)
                current = target
                depth += 1
            except: break
        
        final_ips = []
        try:
            ans_a = self.resolver.resolve(current, 'A')
            final_ips = [str(ip) for ip in ans_a]
        except: pass
        return chain, final_ips

    def process_discovery(self, r_type, fqdn, data):
        self.found_subdomains.add(fqdn)
        if r_type == 'A':
            self.a_records.append({"fqdn": fqdn, "ip": data})
            self.discovered_ips.add(data)
        elif r_type == 'AAAA':
             self.aaaa_records.append({"fqdn": fqdn, "ipv6": data})
        elif r_type == 'CNAME':
            chain, final_ips = self.resolve_cname_chain(fqdn)
            target = data
            if self.is_cdn(target) or any(self.is_cdn(link) for link in chain):
                is_cdn_flag = True
                if final_ips:
                    for ip in final_ips: self.cdn_ips.add(ip)
            else:
                is_cdn_flag = False
                if final_ips:
                    for ip in final_ips: self.discovered_ips.add(ip)
            
            self.cname_records.append({"fqdn": fqdn, "target": target, "chain": chain, "final_ips": final_ips, "is_cdn": is_cdn_flag})
            return is_cdn_flag
        return False

    def zone_transfer(self):
        console.print("\n[bold cyan][*] Fase 3: Intento de Transferencia de Zona (AXFR)[/bold cyan]")
        try:
            zone = dns.zone.from_xfr(dns.query.xfr(self.dns_server, self.domain))
            console.print("[bold green][V] ¡ÉXITO! Transferencia de zona permitida. Volcando registros:[/bold green]")
            
            axfr_table = Table(show_header=True, header_style="bold magenta")
            axfr_table.add_column("Nombre", style="cyan"); axfr_table.add_column("Tipo", justify="center"); axfr_table.add_column("Dato")
            
            for name, node in zone.nodes.items():
                for rdataset in node.rdatasets:
                    fqdn = f"{name}.{self.domain}" if str(name) != "@" else self.domain
                    r_type = dns.rdatatype.to_text(rdataset.rdtype)
                    r_data = str(rdataset[0])
                    
                    is_cdn = self.process_discovery(r_type, fqdn, r_data)
                    if is_cdn: axfr_table.add_row(fqdn, f"[dim]{r_type}[/dim]", f"[dim]{r_data} (WAF/CDN)[/dim]")
                    else: axfr_table.add_row(fqdn, r_type, r_data)
                        
            console.print(axfr_table)
            return True 
        except:
            console.print("[bold red][X] FALLO:[/bold red] Transferencia denegada (AXFR Failed).")
            return False

    def check_wildcard(self, target_domain):
        random_sub = ''.join(random.choices(string.ascii_lowercase, k=12))
        try:
            self.resolver.resolve(f"{random_sub}.{target_domain}", 'A')
            return True
        except: return False

    def brute_force(self, wordlist_path, target_domain):
        console.print(f"\n[bold cyan][*] Fase 4: Fuerza Bruta en {target_domain}[/bold cyan]")
        if not os.path.exists(wordlist_path): return []
        if self.check_wildcard(target_domain):
            console.print(f"[bold red][!] ALERTA WILDCARD:[/bold red] Atrapa todas las peticiones. Se cancela la fuerza bruta.")
            return []
            
        with open(wordlist_path, 'r') as f:
            subdomains = [line.strip() for line in f if line.strip()]

        def check_sub(sub):
            fqdn = f"{sub}.{target_domain}"
            results = []
            
            
            brute_resolver = dns.resolver.Resolver(configure=False)
            if self.evasive:
                brute_resolver.nameservers = [random.choice(self.public_resolvers)]
            else:
                brute_resolver.nameservers = [self.dns_server] # Modo HTB / Local
            
            brute_resolver.timeout = 2
            brute_resolver.lifetime = 2

            try:
                for rdata in brute_resolver.resolve(fqdn, 'A'): results.append(('A', fqdn, str(rdata)))
            except: pass

            try:
                for rdata in brute_resolver.resolve(fqdn, 'AAAA'): results.append(('AAAA', fqdn, str(rdata)))
            except: pass

            if not results:
                try:
                    for rdata in brute_resolver.resolve(fqdn, 'CNAME'): results.append(('CNAME', fqdn, str(rdata)))
                except: pass

            return results if results else None

        nuevos_encontrados = []
        with Progress() as progress:
            task = progress.add_task("[green]Fuerza bruta...", total=len(subdomains))
            with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
                futures = {executor.submit(check_sub, sub): sub for sub in subdomains}
                for future in concurrent.futures.as_completed(futures):
                    progress.advance(task)
                    result_list = future.result()
                    
                    if result_list:
                        for r_type, fqdn, data in result_list:
                            if fqdn not in nuevos_encontrados: nuevos_encontrados.append(fqdn)
                            is_cdn = self.process_discovery(r_type, fqdn, data)
                            if is_cdn: progress.console.print(f"[dim][+][/dim] [dim cyan]{fqdn}[/dim cyan] -> [dim yellow]{data}[/dim yellow] [dim]({r_type} - CDN)[/dim]")
                            else: progress.console.print(f"[bold green][+][/bold green] [cyan]{fqdn}[/cyan] -> [yellow]{data}[/yellow] ({r_type})")
                                
        return list(set(nuevos_encontrados))

    def mutate_and_brute(self, wordlist_path):
        console.print("\n[bold cyan][*] Fase 4.5: Permutaciones Inteligentes (Mutaciones)[/bold cyan]")
        if not self.found_subdomains: return
        suffixes = ['-dev', '-test', '-staging', '-v1', '-v2', '1', '2', '-admin', '-api']
        mutations = set()
        
        for fqdn in list(self.found_subdomains):
            part = fqdn.split('.')[0]
            if part and part != self.domain.split('.')[0]:
                for suf in suffixes:
                    mutated = f"{part}{suf}.{self.domain}"
                    if mutated not in self.found_subdomains: mutations.add(mutated)

        if not mutations: return
        console.print(f"[i]Probando {len(mutations)} mutaciones...[/i]")

        def check_mutation(fqdn):
            mut_resolver = dns.resolver.Resolver(configure=False)
            mut_resolver.nameservers = [random.choice(self.public_resolvers)] if self.evasive else [self.dns_server]
            try:
                ans = mut_resolver.resolve(fqdn, 'A')
                return ('A', fqdn, str(ans[0]))
            except: return None

        with Progress() as progress:
            task = progress.add_task("[green]Mutando...", total=len(mutations))
            with concurrent.futures.ThreadPoolExecutor(max_workers=30) as executor:
                futures = {executor.submit(check_mutation, m): m for m in mutations}
                for future in concurrent.futures.as_completed(futures):
                    progress.advance(task)
                    res = future.result()
                    if res:
                        r_type, fqdn, data = res
                        is_cdn = self.process_discovery(r_type, fqdn, data)
                        if not is_cdn: progress.console.print(f"[bold green][Mutación][/bold green] [cyan]{fqdn}[/cyan] -> [yellow]{data}[/yellow]")

    def check_takeover(self):
        console.print("\n[bold cyan][*] Fase 5: Análisis de Subdomain Takeover[/bold cyan]")
        if not self.cname_records: return
        vulnerable_services = ['s3.amazonaws.com', 'github.io', 'herokuapp.com', 'pantheonsite.io', 'zendesk.com', 'azurewebsites.net', 'trafficmanager.net']
        takeover_found = False
        table = Table(show_header=True, header_style="bold red")
        table.add_column("Subdominio Vulnerable (CNAME)"); table.add_column("Apunta a (Servicio Externo)")
        
        for record in self.cname_records:
            fqdn = record["fqdn"]
            target = record["target"]
            for service in vulnerable_services:
                if service in target.lower():
                    table.add_row(fqdn, target)
                    takeover_found = True
                    break
        if takeover_found:
            console.print("[bold red][!] ALERTA CRÍTICA: Posibles vulnerabilidades de Takeover detectadas.[/bold red]")
            console.print(table)
        else: console.print("[green][V] No se detectaron patrones de Takeover.[/green]")

    def reverse_sweep(self):
        console.print("\n[bold cyan][*] Fase 6: Barrido Inverso de Red IPv4 (Reverse PTR Sweep)[/bold cyan]")
        clean_ips = self.discovered_ips - self.cdn_ips
        if not clean_ips:
            console.print("[dim]No hay IPs descubiertas o todas pertenecen a WAFs/CDNs. Escaneo cancelado.[/dim]")
            return

        subnets = set([f"{ip.split('.')[0]}.{ip.split('.')[1]}.{ip.split('.')[2]}" for ip in clean_ips if len(ip.split('.')) == 4])
        console.print(f"[i]Se han identificado {len(subnets)} subredes reales (/24). CDNs excluidos. Escaneando...[/i]")

        def check_ptr(ip_target):
            try:
                ans = self.resolver.resolve(dns.reversename.from_address(ip_target), 'PTR')
                return (ip_target, str(ans[0]))
            except: return None

        with Progress() as progress:
            task = progress.add_task("[green]Barrido PTR...", total=len(subnets)*254)
            with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
                futures = [executor.submit(check_ptr, f"{s}.{i}") for s in subnets for i in range(1, 255)]
                for future in concurrent.futures.as_completed(futures):
                    progress.advance(task)
                    res = future.result()
                    if res:
                        self.ptr_records.append({"ip": res[0], "fqdn": res[1]})
                        progress.console.print(f"[bold magenta][PTR][/bold magenta] [yellow]{res[0]}[/yellow] -> [cyan]{res[1]}[/cyan]")

    def export_to_json(self):
        console.print("\n[bold cyan][*] Fase 7: Exportando Inteligencia para Neo4j...[/bold cyan]")
        recon_data = {
            "metadata": {"target_domain": self.domain, "dns_server": self.dns_server, "scan_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S")},
            "records": {
                "A_Records": self.a_records, "AAAA_Records": self.aaaa_records,
                "CNAME_Records": self.cname_records, "PTR_Records": self.ptr_records,
                "SRV_Records": self.srv_records, "Cache_Snooping": self.cache_snooping_records,
                "Passive_Subdomains": list(self.found_subdomains) 
            }
        }
        filename = f"recon_{self.domain.replace('.', '_')}.json"
        with open(filename, 'w') as f: json.dump(recon_data, f, indent=4)
        console.print(f"[bold green][V] Datos exportados exitosamente a:[/bold green] [bold white]{filename}[/bold white]")

if __name__ == "__main__":
    
    parser = argparse.ArgumentParser(description="DNS Enumerator Avanzado - Modo HackTheBox & Red Team")
    parser.add_argument("domain", help="Dominio objetivo (ej. inlanefreight.htb)")
    parser.add_argument("dns_server", help="IP del servidor DNS a consultar")
    parser.add_argument("-w", "--wordlist", help="Ruta al diccionario para fuerza bruta", default=None)
    parser.add_argument("-e", "--evasive", action="store_true", help="Usa resolvers públicos rotativos (NO usar en HTB/entornos locales cerrados)")
    
    args = parser.parse_args()

    # Inicializamos con el flag evasive
    enumerator = DNSEnumerator(args.domain, args.dns_server, evasive=args.evasive)
    enumerator.print_header()
    
    # Reconocimiento Pasivo y Básico
    enumerator.passive_recon_all()
    enumerator.basic_recon()
    enumerator.fingerprint_server()
    enumerator.dns_cache_snooping()
    enumerator.check_dnssec_zone_walking()
    enumerator.enum_srv_records()
    
    # Transferencia de Zona
    axfr_success = enumerator.zone_transfer()
    
    # Lógica Recursiva
    if axfr_success and enumerator.found_subdomains:
        console.print("\n[bold magenta][*] Iniciando Fase Opcional: RECURSIVIDAD SOBRE DESCUBRIMIENTOS[/bold magenta]")
        for subdominio in list(enumerator.found_subdomains):
            if subdominio != args.domain and args.domain in subdominio:
                console.print(f"\n[cyan]>> Intentando AXFR en subzona:[/cyan] [bold]{subdominio}[/bold]")
                sub_enum = DNSEnumerator(subdominio, args.dns_server, evasive=args.evasive)
                sub_axfr = sub_enum.zone_transfer()
                
                if not sub_axfr and args.wordlist:
                    sub_enum.brute_force(args.wordlist, subdominio)
                
                # Sincronizamos resultados
                enumerator.a_records.extend(sub_enum.a_records)
                enumerator.aaaa_records.extend(sub_enum.aaaa_records)
                enumerator.cname_records.extend(sub_enum.cname_records)
                enumerator.discovered_ips.update(sub_enum.discovered_ips)
                enumerator.cdn_ips.update(sub_enum.cdn_ips)
                    
    elif not axfr_success and args.wordlist:
        descubiertos = enumerator.brute_force(args.wordlist, args.domain)
        if descubiertos:
            console.print("\n[bold magenta][*] Iniciando Fase Opcional: RECURSIVIDAD PROFUNDA[/bold magenta]")
            for subdominio in descubiertos:
                enumerator.brute_force(args.wordlist, subdominio)
                
    elif not axfr_success and not args.wordlist:
        console.print("\n[yellow][i] AXFR falló. Para intentar fuerza bruta, usa el parámetro -w con un diccionario.[/i][/yellow]")

    # Mutaciones y Fases Finales
    if args.wordlist:
        enumerator.mutate_and_brute(args.wordlist)
        
    enumerator.check_takeover()
    enumerator.reverse_sweep() 
    enumerator.export_to_json() 

    console.print("\n[bold blue][*] Tareas finalizadas. Mapeo completado de forma satisfactoria.[/bold blue]")