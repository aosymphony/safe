---
translated_from: {source: md/leases.md, sha256: dddac8df35d357140b9c9b44081fabb6db88b72202024a1e95e18bb309374f3a, lang: de}
---

# Leases

Eine Lease ist ein Secret mit einer Lebensdauer, das sein Backend beendet: eine dynamische Credential (ein Datenbankkonto, das OpenBao für einen Nutzer erzeugt hat) oder das eigene Anmelde-Token eines Treibers.
Der Lease-Tracker (Crate `safe-lease`) hält jede Lease fest, die AO nimmt, erneuert sie, solange ihr Nutzer lebt, widerruft sie, wenn der Nutzer geendet hat, und schreibt jeden dieser Vorgänge ins Audit.

## 1. Das Ledger

- Eine Datei pro Lease: `$AO_DATA/state/safe/leases/<short>.json` (0600 in einem 0700-Verzeichnis, daneben geschrieben und an ihren Platz umbenannt).
- `<short>` ist der Name der Lease im Ledger: 16 Hex-Ziffern des SHA-256 aus ihrer Art, ihrem Backend und ihrer ID.
- Jede Änderung geschieht unter einem exklusiven `flock` von `.lock`; ein Datensatz, den ein anderer Prozess inzwischen geschlossen hat, wird nie wieder offen geschrieben.
- Ein Datensatz enthält keinen Wert.

| Feld | Bedeutung |
|---|---|
| `id` | die Lease-ID des Backends; für ein Anmelde-Token sein Accessor (der das Token erneuern und widerrufen kann und nicht das Token ist) |
| `kind` | `dynamic` (eine dynamische Credential) oder `token` (die Anmeldung eines Treibers) |
| `backend`, `reference` | wo sie ist; die Referenz einer Anmeldung ist `safe://<backend>/auth/<method>` |
| `operation` | was sie erzeugt hat: `lease` oder `probe` (ein Test) |
| `principal`, `assurance`, `channel`, `job`, `job_kind`, `reason` | der Zugriffskontext, in dem sie genommen wurde |
| `holder` | der Nutzer: `pid`, die Kernel-Startzeit dieser PID, der Host |
| `issued`, `ttl`, `expires`, `renewable` | ihre Zeit: Sekunden seit der Epoche, die zuletzt gewährte Lebensdauer |
| `renewals`, `renewed` | wie oft und wann sie erneuert wurde |
| `state` | `held` · `revoked` · `expired` · `gone` |
| `closed`, `closed_why` | wann und warum sie geschlossen wurde |
| `alerted` | der Alarm `unrevoked` wurde ausgelöst |
| `abandoned` | ihr Nutzer hat sie aufgegeben und konnte sie nicht widerrufen |
| `last_error` | warum die letzte Erneuerung oder der letzte Widerruf fehlschlug |

- Geschlossene Datensätze werden sieben Tage behalten, dann von einem Durchlauf entfernt.

## 2. Der Nutzer

- Eine Lease wird von einem Prozess auf einem Host gehalten: der Workflow-Engine, die einen Schritt ausführt, einem Daemon, dem Prozess, den `--hold-pid` nennt.
- Der Nutzer wird über seine PID und die Kernel-Startzeit dieser PID (`/proc/<pid>/stat`) erkannt, sodass eine wiederverwendete PID nicht für ihn gehalten wird.
- Ein Zombie hat geendet.
- Eine auf einem anderen Host gehaltene Lease wird von hier aus nie beurteilt: Ihr Status bleibt `held`, bis ihre Zeit abgelaufen ist.

## 3. Auch eine Anmeldung ist eine Lease

- OpenBao beendet die Leases eines Tokens, wenn das Token endet.
- Ein Nutzer, der eine dynamische Credential hält, hält daher die Anmeldung, die sie genommen hat: Der Tracker hält den Accessor des Tokens als zweite Lease desselben Nutzers und Jobs fest.
- Die Anmeldung wird über ihren Accessor erneuert und widerrufen (`auth/token/renew-accessor`, `auth/token/revoke-accessor`), nach denselben Regeln wie die Credential.
- Ein Durchlauf behandelt die Credentials vor den Anmeldungen, sodass eine Credential über ihre eigene ID widerrufen und nicht nur als verschwunden vorgefunden wird.
- Die maximale Lebensdauer des Tokens begrenzt die der Credential: Eine Lease lebt nicht länger als die Anmeldung, die sie genommen hat.
- Ein Kommando, das keine Lease hält, beendet seine eigene Anmeldung, bevor es endet; das ist eine `revoke`-Zeile im Audit.

## 4. Der Status einer Lease

| Status | Bedeutung | offen |
|---|---|---|
| `held` | ihr Nutzer läuft, mehr als `--near-seconds` übrig | ja |
| `near-expiry` | ihr Nutzer läuft, `--near-seconds` oder weniger übrig | ja |
| `unrevoked` | ihr Nutzer hat geendet oder sie aufgegeben, ohne sie zu widerrufen — der Alarm | ja |
| `expired` | über ihre Lebensdauer hinaus und nie von AO widerrufen; das Backend hat sie beendet | bis ein Durchlauf sie schließt |
| `revoked` | bei ihrem Backend widerrufen | nein |
| `gone` | das Backend kannte sie nicht mehr, als AO erneuerte oder widerrief | nein |

## 5. Der Durchlauf

`aoex safe renew leases` geht einmal über das Ledger; ein Zeitplan führt es aus (jede Minute für Leases von Minuten).

1. Eine Lease über ihre Lebensdauer hinaus wird als `expired` geschlossen, mit einem `expired`-Ereignis im Audit.
2. Eine Lease, deren Nutzer geendet hat (oder sie aufgegeben hat), löst den Alarm aus: ein `unrevoked`-Ereignis im Audit, einmal pro Lease, wie oft der Durchlauf auch läuft.
3. Diese Lease wird dann bei ihrem Backend widerrufen und geschlossen (`--revoke-ended false` lässt sie für einen Betreiber stehen; der Durchlauf endet dann mit Exit 1).
4. Eine Lease, die ein lebender Nutzer hält, wird erneuert, wenn ein Drittel ihrer Lebensdauer übrig ist, oder `--before-seconds`.
5. Eine Erneuerung einer dynamischen Credential braucht AOs Richtlinie: die Regel, die `renew` erlaubt oder die Operation, die die Lease erzeugt hat, für den festgehaltenen Principal und Job noch erlaubt; eine Lease, deren Regel entfernt wurde, wird nicht erneuert.
6. Eine Anmeldung wird ohne Regel erneuert: Sie gehört dem Treiber selbst, keine Referenz der Richtlinie.
7. Eine Lease, die das Backend nicht mehr kennt, wird als `gone` geschlossen.
8. Eine fehlgeschlagene Erneuerung oder ein fehlgeschlagener Widerruf lässt die Lease offen, mit dem Grund in `last_error`; der nächste Durchlauf versucht es erneut.
9. Geschlossene Datensätze, die älter als sieben Tage sind, werden entfernt.

- Es läuft ein Durchlauf zur Zeit: Ein zweiter, inzwischen gestarteter tut nichts und sagt es.
- `--dry-run` meldet, was der Durchlauf tun würde, fragt kein Backend und ändert nichts.
- Der Durchlauf meldet sich mit der konfigurierten Anmeldung des Backends an und beendet diese Anmeldung, wenn er fertig ist.

## 6. Der Alarm

- Eine von einem beendeten Nutzer hinterlassene Lease ist der Alarm aus Design §8.
- Er ist das Audit-Ereignis `lease` mit dem Ergebnis `unrevoked`, der ID der Lease, ihrem Job und den verbleibenden Sekunden.
- `aoex safe list leases` endet mit Exit 1, solange eine Lease `unrevoked` oder `expired` ist.
- Die Messgröße `safe.leases.unrevoked` zählt sie.
- Ein Widerruf — durch den Durchlauf oder `aoex safe revoke lease` — löscht ihn.

## 7. Die Messgrößen

`aoex safe list leases --emit gauges` gibt ein JSON-Objekt aus, die Form, die die `exec`-Collector-Bindung von moni liest:

| Messgröße | Bedeutung |
|---|---|
| `safe.leases.held` | offene Leases |
| `safe.leases.near_expiry` | offene Leases mit `--near-seconds` oder weniger übrig (Standard 300) und einem lebenden Nutzer |
| `safe.leases.unrevoked` | von einem beendeten Nutzer hinterlassene Leases |
| `safe.leases.expired` | Leases über ihre Lebensdauer hinaus, die noch kein Durchlauf geschlossen hat |
| `safe.lease.seconds_left` | die wenigsten Sekunden, die irgendeiner offenen Lease bleiben; fehlt, wenn keine offen ist |

- `--emit lines` gibt InfluxDB Line Protocol aus: `safe_lease_seconds_left` pro offener Lease (Tags `lease`, `backend`, `kind`, `status`, `job`, `principal`) und die Zählungen.
- Ein Feed trägt den Fehler als Messgröße und endet mit Exit 0; der Collector behält seinen Messwert.
- safe gibt den Feed aus und sendet nichts: Eine Collector-Bindung oder ein Zeitplan führt das Kommando aus.
- Noch kein moni-Check-Paket liest diese Messgrößen.

## 8. Kommandos

| Kommando | was |
|---|---|
| `aoex safe list leases` | das Ledger: Status, Art, verbleibende Zeit, Erneuerungen, Referenz, Nutzer |
| `aoex safe renew leases` | ein Durchlauf |
| `aoex safe revoke lease --lease <LEASE_NAME>` | eine Lease über ihren Kurznamen (ein Präfix, das genau eine nennt) oder ihre ID widerrufen |
| `aoex safe revoke lease --job-id J` | jede offene Lease eines Jobs widerrufen: die Credential und ihre Anmeldung |
| `aoex safe revoke lease --ended true` | jede Lease widerrufen, deren Nutzer geendet hat |
| `aoex safe test ref --reference <dynamic reference>` | leasen, den Wert verwerfen, sofort widerrufen |
| `aoex safe test ref --reference <dynamic reference> --hold-pid P` | leasen, den Wert verwerfen, die Lease und ihre Anmeldung von Prozess P gehalten lassen |

- `revoke lease` braucht eine Richtlinienregel, die `revoke` auf der Referenz der Lease erlaubt; die Referenz einer Anmeldung ist `safe://<backend>/auth/<method>`.
- Die Audit-Zeile des Widerrufs nennt, wer widerrufen hat und warum (`--reason`).

## 9. Für einen Nutzer in Rust

| Aufruf | wann |
|---|---|
| `Tracker::acquire(backend, reference, Operation::Lease, ctx, Holder::me(), detail)` | eine dynamische Credential nehmen: Der Wert kommt zurück, die Lease wird festgehalten und auditiert; ohne Datensatz wird die Lease sofort widerrufen |
| `Tracker::record_session(backend_id, session, ctx, Holder::me())` dann `backend.leave_session()` | die Anmeldung halten, die sie genommen hat |
| `Tracker::release_job(drivers, job, why)` | der Job endet: seine Leases widerrufen |
| `Tracker::release_holder(drivers, &Holder::me(), why)` | der Nutzer stoppt: alles widerrufen, was er hält |
| `Tracker::pass(drivers, policy, options)` | der eigene Durchlauf eines Daemons, statt des geplanten Kommandos |

- Der Aufrufer fragt vor `acquire` AOs Richtlinie, wie bei jedem Zugriff.
- `acquire` schreibt zuerst die Audit-Zeile, dann den Datensatz: Wenn eines davon nicht geschrieben werden kann, wird die Lease sofort widerrufen, und kein Wert wird übergeben.
- `Tracker::release_named(drivers, shorts, why)` gibt benannte Leases zurück; eine, die sich nicht widerrufen lässt, wird als `abandoned` markiert: nie erneuert, `unrevoked` für den nächsten Durchlauf, obwohl der Prozess ihres Nutzers noch läuft.

## 10. Die Workflow-Engine als Nutzer

- wfen nimmt eine dynamische Credential, die ein Schritt nennt (eine Credential oder ein `env:`-Eintrag, geschrieben als `safe://<store>/<database mount>/creds/<role>`), über `Tracker::acquire` und fragt die Richtlinie nach `lease`.
- Der Nutzer ist der Engine-Prozess, der Job ist der Lauf (`AO_RUN_ID`, Art `<family>.<workflow>`).
- Die Anmeldung, die die Lease genommen hat, wird mit ihr gehalten.
- Wenn der Schritt endet — ok, fehlgeschlagen, Zeitüberschreitung —, widerruft die Engine beide; was sie nicht widerrufen kann, gibt sie an den Durchlauf ab.
- Eine Engine, die stirbt, hinterlässt Leases, deren Nutzer geendet hat; der Durchlauf widerruft sie.
- Ein Schritt, der länger dauert als die Lebensdauer seiner Lease, verlässt sich für die Erneuerung auf den geplanten Durchlauf.
- Jede Referenz eines Schritts ist eine eigene Lease: `#username` und `#password`, als zwei Referenzen geschrieben, sind zwei Konten; die Referenz ohne Feld übergibt beides als ein JSON-Objekt.

## 11. Was die Eigentümer des Backends gewähren

Eine Anmeldung, die dynamische Credentials nimmt und Leases hält, braucht in der eigenen Richtlinie von OpenBao:

| Pfad | Fähigkeit | für |
|---|---|---|
| `<database mount>/creds/<role>` | `read` | die Lease |
| `sys/leases/renew` | `update` | Erneuerungen |
| `sys/leases/revoke` | `update` | Widerrufe |
| `auth/token/renew-accessor` | `update` | das Erneuern einer gehaltenen Anmeldung |
| `auth/token/revoke-accessor` | `update` | das Widerrufen einer gehaltenen Anmeldung |

- `aoex safe render manifest` erzeugt die vier `sys/`- und `auth/`-Pfade für jeden Principal eines `bao`-Backends, dessen Regeln `lease`, `renew` oder `revoke` nennen, neben den Pfaden der Regeln selbst.
