// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.21 (build 260).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// User-facing texts of `RoamSwitchWatchdog` (its restart / give-up
/// notifications) in all ten app languages.
///
/// The watchdog is a separate tool process without the app's `.lproj` /
/// `Localizable.xcstrings` resources, so `loc()` is unavailable there; the texts
/// live in this self-contained table instead (unit-tested for placeholder parity
/// in `WatchdogMessagesTests`). Language selection mirrors `AppLanguage`: the
/// user's in-app choice (`RoamSwitch.appLanguage` in the app's preferences
/// domain), else the first supported system language, else English.
enum WatchdogMessages {
    static let languages = ["ja", "en", "zh-Hans", "zh-Hant", "ko", "de", "fr", "es", "it", "pt-PT"]

    /// The raw values name the texts in the notification history (`NotificationText`, table `watchdog`): keep them.
    enum Key: String, CaseIterable {
        /// (no placeholders)
        case restartTitle
        /// %lld = seconds, %lld = attempt, %lld = max attempts
        case restartBody
        /// (no placeholders)
        case limitTitle
        /// %lld = max attempts
        case limitBody
        /// (no placeholders)
        case hangTitle
        /// %lld = seconds without an answer, %lld = seconds until the restart, %lld = attempt, %lld = max attempts
        case hangBody
        /// ここから下は差し込みなし。
        case startStuckTitle
        case startStuckBody
        case hangStoppedTitle
        case hangStoppedBody
        case hangNotEndedTitle
        case hangNotEndedBody
        case recordBlockedTitle
        case recordBlockedBody
    }

    static func text(_ key: Key, language: String) -> String {
        let table = table(for: key)
        return table[language] ?? table["en"] ?? ""
    }

    static func table(for key: Key) -> [String: String] {
        switch key {
        case .restartTitle:
            return [
                "ja": "RoamSwitch 自動再起動",
                "en": "RoamSwitch automatic restart",
                "zh-Hans": "RoamSwitch 自动重启",
                "zh-Hant": "RoamSwitch 自動重新啟動",
                "ko": "RoamSwitch 자동 재시작",
                "de": "RoamSwitch: automatischer Neustart",
                "fr": "RoamSwitch : redémarrage automatique",
                "es": "RoamSwitch: reinicio automático",
                "it": "RoamSwitch: riavvio automatico",
                "pt-PT": "RoamSwitch: reinício automático",
            ]
        case .restartBody:
            return [
                "ja": "RoamSwitch が予期せず終了したため、%lld秒後に自動再起動します (試行 %lld/%lld 回)",
                "en": "RoamSwitch quit unexpectedly and will restart automatically in %lld s (attempt %lld of %lld)",
                "zh-Hans": "RoamSwitch 意外退出，将在 %lld 秒后自动重启（第 %lld/%lld 次尝试）",
                "zh-Hant": "RoamSwitch 意外結束，將在 %lld 秒後自動重新啟動（第 %lld/%lld 次嘗試）",
                "ko": "RoamSwitch가 예기치 않게 종료되어 %lld초 후 자동으로 다시 시작합니다 (시도 %lld/%lld회)",
                "de": "RoamSwitch wurde unerwartet beendet und startet in %lld s automatisch neu (Versuch %lld von %lld)",
                "fr": "RoamSwitch s’est arrêté de façon inattendue et redémarrera automatiquement dans %lld s (tentative %lld sur %lld)",
                "es": "RoamSwitch se cerró inesperadamente y se reiniciará automáticamente en %lld s (intento %lld de %lld)",
                "it": "RoamSwitch si è chiuso in modo imprevisto e verrà riavviato automaticamente tra %lld s (tentativo %lld di %lld)",
                "pt-PT": "O RoamSwitch terminou inesperadamente e será reiniciado automaticamente dentro de %lld s (tentativa %lld de %lld)",
            ]
        case .limitTitle:
            return [
                "ja": "⚠️ RoamSwitch 自動再起動停止",
                "en": "⚠️ RoamSwitch automatic restart stopped",
                "zh-Hans": "⚠️ RoamSwitch 已停止自动重启",
                "zh-Hant": "⚠️ RoamSwitch 已停止自動重新啟動",
                "ko": "⚠️ RoamSwitch 자동 재시작 중지",
                "de": "⚠️ RoamSwitch: automatischer Neustart gestoppt",
                "fr": "⚠️ RoamSwitch : redémarrage automatique arrêté",
                "es": "⚠️ RoamSwitch: reinicio automático detenido",
                "it": "⚠️ RoamSwitch: riavvio automatico interrotto",
                "pt-PT": "⚠️ RoamSwitch: reinício automático interrompido",
            ]
        case .hangTitle:
            return [
                "ja": "RoamSwitch の応答がなくなったので再起動しました",
                "en": "RoamSwitch stopped responding and was restarted",
                "zh-Hans": "RoamSwitch 无响应，已重新启动",
                "zh-Hant": "RoamSwitch 沒有回應，已重新啟動",
                "ko": "RoamSwitch가 응답하지 않아 다시 시작했습니다",
                "de": "RoamSwitch reagierte nicht mehr und wurde neu gestartet",
                "fr": "RoamSwitch ne répondait plus et a été redémarré",
                "es": "RoamSwitch dejó de responder y se ha reiniciado",
                "it": "RoamSwitch non rispondeva più ed è stato riavviato",
                "pt-PT": "O RoamSwitch deixou de responder e foi reiniciado",
            ]
        case .hangBody:
            return [
                "ja": "RoamSwitch が%lld秒以上応答しなかったため終了させ、%lld秒後に起動し直します (試行 %lld/%lld 回)",
                "en": "RoamSwitch did not respond for over %lld s, so it was ended and will start again in %lld s (attempt %lld of %lld)",
                "zh-Hans": "RoamSwitch 超过 %lld 秒没有响应，已将其结束，并将在 %lld 秒后重新启动（第 %lld/%lld 次尝试）",
                "zh-Hant": "RoamSwitch 超過 %lld 秒沒有回應，已將其結束，並將在 %lld 秒後重新啟動（第 %lld/%lld 次嘗試）",
                "ko": "RoamSwitch가 %lld초 이상 응답하지 않아 종료했으며, %lld초 후 다시 시작합니다 (시도 %lld/%lld회)",
                "de": "RoamSwitch hat über %lld s nicht reagiert, wurde beendet und startet in %lld s neu (Versuch %lld von %lld)",
                "fr": "RoamSwitch n’a pas répondu pendant plus de %lld s ; il a été arrêté et redémarrera dans %lld s (tentative %lld sur %lld)",
                "es": "RoamSwitch no respondió durante más de %lld s; se cerró y se reiniciará en %lld s (intento %lld de %lld)",
                "it": "RoamSwitch non ha risposto per oltre %lld s; è stato chiuso e verrà riavviato tra %lld s (tentativo %lld di %lld)",
                "pt-PT": "O RoamSwitch não respondeu durante mais de %lld s; foi terminado e será reiniciado dentro de %lld s (tentativa %lld de %lld)",
            ]
        case .limitBody:
            return [
                "ja": "連続クラッシュ回数が上限 (%lld 回) に達したため、自動再起動を停止しました。「アプリケーション」の RoamSwitch を開いてください。",
                "en": "Automatic restart was stopped because the number of consecutive crashes reached the limit (%lld). Open RoamSwitch from Applications.",
                "zh-Hans": "连续崩溃次数已达上限（%lld 次），已停止自动重启。请从“应用程序”中打开 RoamSwitch。",
                "zh-Hant": "連續當機次數已達上限（%lld 次），已停止自動重新啟動。請從「應用程式」中打開 RoamSwitch。",
                "ko": "연속 충돌 횟수가 상한(%lld회)에 도달하여 자동 재시작을 중지했습니다. ‘응용 프로그램’에서 RoamSwitch를 여세요.",
                "de": "Der automatische Neustart wurde gestoppt, weil die Zahl aufeinanderfolgender Abstürze das Limit (%lld) erreicht hat. Öffnen Sie RoamSwitch aus „Programme“.",
                "fr": "Le redémarrage automatique a été arrêté car le nombre de plantages consécutifs a atteint la limite (%lld). Ouvrez RoamSwitch depuis Applications.",
                "es": "Se detuvo el reinicio automático porque el número de bloqueos consecutivos alcanzó el límite (%lld). Abra RoamSwitch desde Aplicaciones.",
                "it": "Il riavvio automatico è stato interrotto perché il numero di arresti anomali consecutivi ha raggiunto il limite (%lld). Apri RoamSwitch da Applicazioni.",
                "pt-PT": "O reinício automático foi interrompido porque o número de falhas consecutivas atingiu o limite (%lld). Abra o RoamSwitch a partir de Aplicações.",
            ]
        case .startStuckTitle:
            return [
                "ja": "RoamSwitch の起動が終わりません",
                "en": "RoamSwitch has not finished starting",
                "zh-Hans": "RoamSwitch 一直未完成启动",
                "zh-Hant": "RoamSwitch 一直未完成啟動",
                "ko": "RoamSwitch 시작이 끝나지 않습니다",
                "de": "RoamSwitch wird nicht fertig gestartet",
                "fr": "Le démarrage de RoamSwitch ne se termine pas",
                "es": "RoamSwitch no termina de arrancar",
                "it": "L’avvio di RoamSwitch non si completa",
                "pt-PT": "O RoamSwitch não termina o arranque",
            ]
        case .startStuckBody:
            return [
                "ja": "起動し直しても起動が終わらず、保護が始まっていない可能性があります。アクティビティモニタで RoamSwitch を強制終了して、開き直してください。直らないときは Mac を再起動し、最新版を入れ直してください。",
                "en": "It was restarted once but still has not finished starting, so protection may not be running. Force quit RoamSwitch in Activity Monitor and open it again. If that does not help, restart your Mac and reinstall the latest version.",
                "zh-Hans": "重新启动后仍未完成启动，保护功能可能尚未运行。请在“活动监视器”中强制退出 RoamSwitch，然后重新打开。如果仍未解决，请重新启动 Mac 并重新安装最新版本。",
                "zh-Hant": "重新啟動後仍未完成啟動，保護功能可能尚未運作。請在「活動監視器」中強制結束 RoamSwitch，然後重新打開。如果仍未解決，請重新開機並重新安裝最新版本。",
                "ko": "다시 시작해도 시작이 끝나지 않아 보호가 시작되지 않았을 수 있습니다. ‘활성 상태 보기’에서 RoamSwitch를 강제 종료한 뒤 다시 여세요. 해결되지 않으면 Mac을 재시동하고 최신 버전을 다시 설치하세요.",
                "de": "Auch nach einem Neustart wurde der Start nicht abgeschlossen, der Schutz läuft möglicherweise nicht. Beenden Sie RoamSwitch in der Aktivitätsanzeige sofort und öffnen Sie es erneut. Hilft das nicht, starten Sie den Mac neu und installieren Sie die neueste Version.",
                "fr": "Même après un redémarrage, le démarrage ne se termine pas et la protection n’est peut-être pas active. Forcez RoamSwitch à quitter dans Moniteur d’activité, puis rouvrez-le. Sinon, redémarrez le Mac et réinstallez la dernière version.",
                "es": "Aun después de reiniciarlo no termina de arrancar, así que es posible que la protección no esté activa. Fuerce la salida de RoamSwitch en Monitor de Actividad y vuelva a abrirlo. Si no se soluciona, reinicie el Mac e instale de nuevo la última versión.",
                "it": "Anche dopo un riavvio l’avvio non si completa, quindi la protezione potrebbe non essere attiva. Forza l’uscita di RoamSwitch da Monitoraggio Attività e riaprilo. Se non basta, riavvia il Mac e reinstalla l’ultima versione.",
                "pt-PT": "Mesmo depois de reiniciado, o arranque não termina e a proteção pode não estar ativa. Force o RoamSwitch a sair no Monitor de Atividade e volte a abri-lo. Se não resultar, reinicie o Mac e reinstale a versão mais recente.",
            ]
        case .hangStoppedTitle:
            return [
                "ja": "RoamSwitch が応答していません",
                "en": "RoamSwitch is not responding",
                "zh-Hans": "RoamSwitch 无响应",
                "zh-Hant": "RoamSwitch 沒有回應",
                "ko": "RoamSwitch가 응답하지 않습니다",
                "de": "RoamSwitch reagiert nicht",
                "fr": "RoamSwitch ne répond pas",
                "es": "RoamSwitch no responde",
                "it": "RoamSwitch non risponde",
                "pt-PT": "O RoamSwitch não responde",
            ]
        case .hangStoppedBody:
            return [
                "ja": "起動し直しが上限に達したため、終了させていません。アクティビティモニタで RoamSwitch を強制終了して、開き直してください。",
                "en": "The restart limit was reached, so it was left running. Force quit RoamSwitch in Activity Monitor and open it again.",
                "zh-Hans": "重新启动次数已达上限，因此未将其结束。请在“活动监视器”中强制退出 RoamSwitch，然后重新打开。",
                "zh-Hant": "重新啟動次數已達上限，因此未將其結束。請在「活動監視器」中強制結束 RoamSwitch，然後重新打開。",
                "ko": "다시 시작 횟수가 상한에 도달하여 종료하지 않았습니다. ‘활성 상태 보기’에서 RoamSwitch를 강제 종료한 뒤 다시 여세요.",
                "de": "Das Limit für Neustarts ist erreicht, deshalb wurde RoamSwitch nicht beendet. Beenden Sie RoamSwitch in der Aktivitätsanzeige sofort und öffnen Sie es erneut.",
                "fr": "La limite de redémarrages est atteinte, RoamSwitch n’a donc pas été arrêté. Forcez-le à quitter dans Moniteur d’activité, puis rouvrez-le.",
                "es": "Se alcanzó el límite de reinicios, así que no se ha cerrado. Fuerce la salida de RoamSwitch en Monitor de Actividad y vuelva a abrirlo.",
                "it": "È stato raggiunto il limite di riavvii, quindi non è stato chiuso. Forza l’uscita di RoamSwitch da Monitoraggio Attività e riaprilo.",
                "pt-PT": "Foi atingido o limite de reinícios, por isso não foi terminado. Force o RoamSwitch a sair no Monitor de Atividade e volte a abri-lo.",
            ]
        case .hangNotEndedTitle:
            return [
                "ja": "RoamSwitch を終了できません",
                "en": "RoamSwitch could not be ended",
                "zh-Hans": "无法结束 RoamSwitch",
                "zh-Hant": "無法結束 RoamSwitch",
                "ko": "RoamSwitch를 종료할 수 없습니다",
                "de": "RoamSwitch konnte nicht beendet werden",
                "fr": "Impossible d’arrêter RoamSwitch",
                "es": "No se puede cerrar RoamSwitch",
                "it": "Impossibile chiudere RoamSwitch",
                "pt-PT": "Não foi possível terminar o RoamSwitch",
            ]
        case .hangNotEndedBody:
            return [
                "ja": "応答がないため終了させようとしましたが、終了しません。保護が動いていない可能性があります。Mac を再起動してください。",
                "en": "It stopped responding, but it could not be ended. Protection may not be running. Restart your Mac.",
                "zh-Hans": "它没有响应，尝试结束但未能结束。保护功能可能未在运行。请重新启动 Mac。",
                "zh-Hant": "它沒有回應，嘗試結束但未能結束。保護功能可能未在運作。請重新開機。",
                "ko": "응답이 없어 종료하려 했지만 종료되지 않습니다. 보호가 동작하지 않을 수 있습니다. Mac을 재시동하세요.",
                "de": "RoamSwitch reagiert nicht und ließ sich nicht beenden. Der Schutz läuft möglicherweise nicht. Starten Sie den Mac neu.",
                "fr": "RoamSwitch ne répondait plus, mais n’a pas pu être arrêté. La protection n’est peut-être pas active. Redémarrez le Mac.",
                "es": "Dejó de responder, pero no se ha podido cerrar. Es posible que la protección no esté activa. Reinicie el Mac.",
                "it": "Non rispondeva più, ma non è stato possibile chiuderlo. La protezione potrebbe non essere attiva. Riavvia il Mac.",
                "pt-PT": "Deixou de responder, mas não foi possível terminá-lo. A proteção pode não estar ativa. Reinicie o Mac.",
            ]
        case .recordBlockedTitle:
            return [
                "ja": "RoamSwitch の応答を確認できません",
                "en": "Cannot check that RoamSwitch is responding",
                "zh-Hans": "无法确认 RoamSwitch 是否有响应",
                "zh-Hant": "無法確認 RoamSwitch 是否有回應",
                "ko": "RoamSwitch의 응답을 확인할 수 없습니다",
                "de": "Reaktion von RoamSwitch nicht prüfbar",
                "fr": "Impossible de vérifier que RoamSwitch répond",
                "es": "No se puede comprobar si RoamSwitch responde",
                "it": "Impossibile verificare che RoamSwitch risponda",
                "pt-PT": "Não é possível verificar se o RoamSwitch responde",
            ]
        case .recordBlockedBody:
            return [
                "ja": "応答の記録を書けない状態が続いているため、終了させていません。Mac の空き容量を確かめてください。RoamSwitch が反応しないときは、強制終了して開き直してください。開き直しても続くときは、~/Library/Application Support/RoamSwitch の書き込みの権限を確かめてください。",
                "en": "Its status records cannot be written, so it was left running. Check the free space on your Mac. If RoamSwitch does not respond, force quit it and open it again. If this continues after reopening, check that you can write to ~/Library/Application Support/RoamSwitch.",
                "zh-Hans": "状态记录一直无法写入，因此未将其结束。请检查 Mac 的可用空间。如果 RoamSwitch 没有反应，请强制退出后重新打开。如果重新打开后仍然如此，请检查 ~/Library/Application Support/RoamSwitch 的写入权限。",
                "zh-Hant": "狀態記錄一直無法寫入，因此未將其結束。請檢查 Mac 的可用空間。如果 RoamSwitch 沒有反應，請強制結束後重新打開。如果重新打開後仍然如此，請檢查 ~/Library/Application Support/RoamSwitch 的寫入權限。",
                "ko": "상태 기록을 쓸 수 없는 상태가 이어져 종료하지 않았습니다. Mac의 여유 공간을 확인하세요. RoamSwitch가 반응하지 않으면 강제 종료한 뒤 다시 여세요. 다시 열어도 계속되면 ~/Library/Application Support/RoamSwitch의 쓰기 권한을 확인하세요.",
                "de": "Die Statusaufzeichnungen lassen sich nicht schreiben, deshalb wurde RoamSwitch nicht beendet. Prüfen Sie den freien Speicher des Mac. Falls RoamSwitch nicht reagiert, beenden Sie es sofort und öffnen Sie es erneut. Falls das nach dem erneuten Öffnen anhält, prüfen Sie die Schreibrechte für ~/Library/Application Support/RoamSwitch.",
                "fr": "Son état ne peut pas être enregistré, RoamSwitch n’a donc pas été arrêté. Vérifiez l’espace disponible sur le Mac. Si RoamSwitch ne réagit pas, forcez-le à quitter et rouvrez-le. Si cela continue après la réouverture, vérifiez les droits d’écriture sur ~/Library/Application Support/RoamSwitch.",
                "es": "No se puede escribir su registro de estado, así que no se ha cerrado. Compruebe el espacio libre del Mac. Si RoamSwitch no reacciona, fuerce su salida y vuelva a abrirlo. Si continúa después de abrirlo de nuevo, compruebe los permisos de escritura de ~/Library/Application Support/RoamSwitch.",
                "it": "Non è possibile scrivere le registrazioni di stato, quindi non è stato chiuso. Controlla lo spazio libero sul Mac. Se RoamSwitch non reagisce, forzane l’uscita e riaprilo. Se continua dopo la riapertura, controlla i permessi di scrittura di ~/Library/Application Support/RoamSwitch.",
                "pt-PT": "Não é possível escrever os registos de estado, por isso não foi terminado. Verifique o espaço livre no Mac. Se o RoamSwitch não reagir, force a saída e volte a abri-lo. Se continuar depois de voltar a abri-lo, verifique as permissões de escrita de ~/Library/Application Support/RoamSwitch.",
            ]
        }
    }

    /// Maps the user's in-app choice / system preferences to one of `languages`.
    static func languageCode(selected: String?, preferred: [String]) -> String {
        if let selected, languages.contains(selected) { return selected }
        for pref in preferred {
            let p = pref.lowercased()
            if p.hasPrefix("ja") { return "ja" }
            if p.hasPrefix("zh") {
                let traditional = p.contains("hant") || p.hasSuffix("-tw") || p.hasSuffix("-hk") || p.hasSuffix("-mo")
                return traditional ? "zh-Hant" : "zh-Hans"
            }
            if p.hasPrefix("ko") { return "ko" }
            if p.hasPrefix("de") { return "de" }
            if p.hasPrefix("fr") { return "fr" }
            if p.hasPrefix("es") { return "es" }
            if p.hasPrefix("it") { return "it" }
            if p.hasPrefix("pt") { return "pt-PT" }
            if p.hasPrefix("en") { return "en" }
        }
        return "en"
    }

    /// The language to use right now (reads the app's shared preferences domain).
    static func currentLanguage() -> String {
        let selected = UserDefaults(suiteName: StorePaths.preferencesDomain)?.string(forKey: "RoamSwitch.appLanguage")
        return languageCode(selected: selected, preferred: Locale.preferredLanguages)
    }

    static func restartTitle() -> String { text(.restartTitle, language: currentLanguage()) }
    static func restartBody(delay: Int, current: Int, max: Int) -> String {
        String(format: text(.restartBody, language: currentLanguage()), Int64(delay), Int64(current), Int64(max))
    }
    static func limitTitle() -> String { text(.limitTitle, language: currentLanguage()) }
    static func limitBody(max: Int) -> String {
        String(format: text(.limitBody, language: currentLanguage()), Int64(max))
    }

    static func hangTitle() -> String { text(.hangTitle, language: currentLanguage()) }
    static func hangBody(silent: Int, delay: Int, current: Int, max: Int) -> String {
        String(format: text(.hangBody, language: currentLanguage()), Int64(silent), Int64(delay), Int64(current), Int64(max))
    }

    static func current(_ key: Key) -> String { text(key, language: currentLanguage()) }

    static func plainTexts(title: Key, body: Key) -> NotificationTexts {
        NotificationTexts(title: .key(title.rawValue, args: [], table: .watchdog),
                          body: .key(body.rawValue, args: [], table: .watchdog))
    }

    static func hangTexts(silent: Int, delay: Int, current: Int, max: Int) -> NotificationTexts {
        NotificationTexts(title: .key(Key.hangTitle.rawValue, args: [], table: .watchdog),
                          body: .key(Key.hangBody.rawValue, args: [silent, delay, current, max].map { .literal(String($0)) }, table: .watchdog))
    }

    /// The same texts without a language, for the notification history (drawn in the reader's language there).
    static func restartTexts(delay: Int, current: Int, max: Int) -> NotificationTexts {
        NotificationTexts(title: .key(Key.restartTitle.rawValue, args: [], table: .watchdog),
                          body: .key(Key.restartBody.rawValue, args: [delay, current, max].map { .literal(String($0)) }, table: .watchdog))
    }

    static func limitTexts(max: Int) -> NotificationTexts {
        NotificationTexts(title: .key(Key.limitTitle.rawValue, args: [], table: .watchdog),
                          body: .key(Key.limitBody.rawValue, args: [.literal(String(max))], table: .watchdog))
    }
}
