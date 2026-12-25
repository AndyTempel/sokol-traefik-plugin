package sokol_traefik_plugin

import (
	"strconv"
	"strings"
)

// Visitor-facing languages. Shipped pages exist as block.html (English) and
// block.<lang>.html; the copy below must stay in step with the error-pages
// source (src/data/sokol-plugin.ts).
const defaultVisitorLanguage = "en"

// Serbian, Bosnian and Montenegrin readers get the Croatian pages.
var visitorLanguageAliases = map[string]string{
	"en": "en", "sl": "sl", "de": "de", "hr": "hr", "it": "it",
	"sr": "hr", "bs": "hr", "sh": "hr", "cnr": "hr",
}

// visitorLanguage picks the best supported language from an Accept-Language
// header. Ties keep header order; q=0 and unknown languages are ignored.
func visitorLanguage(header string) string {
	best, bestQuality := defaultVisitorLanguage, 0.0
	for index, part := range strings.Split(header, ",") {
		if index >= 32 {
			break
		}
		fields := strings.Split(part, ";")
		tag := strings.ToLower(strings.TrimSpace(fields[0]))
		if dash := strings.IndexByte(tag, '-'); dash >= 0 {
			tag = tag[:dash]
		}
		language, ok := visitorLanguageAliases[tag]
		if !ok {
			continue
		}
		quality := 1.0
		for _, parameter := range fields[1:] {
			parameter = strings.TrimSpace(parameter)
			if strings.HasPrefix(parameter, "q=") {
				value, err := strconv.ParseFloat(strings.TrimPrefix(parameter, "q="), 64)
				if err != nil || value < 0 || value > 1 {
					value = 0
				}
				quality = value
			}
		}
		if quality > bestQuality {
			best, bestQuality = language, quality
		}
	}
	return best
}

// localizedPageName turns block.html into block.sl.html.
func localizedPageName(name, language string) string {
	if language == defaultVisitorLanguage {
		return name
	}
	if dot := strings.LastIndexByte(name, '.'); dot > strings.LastIndexAny(name, `/\`) {
		return name[:dot] + "." + language + name[dot:]
	}
	return name + "." + language
}

type responseText struct {
	Title, Message, Step1, Step2, Footnote string
}

type visitorText struct {
	Help, RequestID, RetryAfter   string
	Block, RateLimit, Unavailable responseText
	InvalidRequest, TooLarge      responseText
	// Built-in challenge page, used only without a mounted pages directory.
	ChallengeTitle, ChallengeLead, ChallengeHelp, ChallengeFootnote string
	ChallengeReady, ChallengeRunning, ChallengeFinishing            string
	ChallengeFailed, ChallengeWarning, ChallengeNoScript            string
}

func textFor(language string) visitorText {
	if text, ok := visitorTexts[language]; ok {
		return text
	}
	return visitorTexts[defaultVisitorLanguage]
}

func (t visitorText) retryGuidance(seconds int) string {
	return strings.ReplaceAll(t.RetryAfter, "{seconds}", strconv.Itoa(seconds))
}

var visitorTexts = map[string]visitorText{
	"en": {
		Help:       "Why am I seeing this? Get help",
		RequestID:  "Request ID",
		RetryAfter: "Wait at least {seconds} seconds before trying again.",
		Block: responseText{
			Title:    "Not on the list.",
			Message:  "This website’s security system stopped your visit to this page. This does not mean you did anything wrong or that your device is at risk.",
			Step1:    "Go back and try opening the website again from its home page.",
			Step2:    "Still blocked? Contact the people who run this website — for example by phone or email — and tell them the request ID below.",
			Footnote: "Refreshing the page again and again will not help. The website’s owners can use the request ID above to check what happened.",
		},
		RateLimit: responseText{
			Title:    "Easy there.",
			Message:  "Too many pages were opened from your internet connection in a short time. Nothing is wrong with your device — the website just needs a short break.",
			Step1:    "Stop refreshing and close any extra tabs of this website.",
			Step2:    "Wait a minute or two, then try once more. If a waiting time is shown below, wait at least that long.",
			Footnote: "Refreshing while you wait can make the pause longer. If this keeps happening, contact the people who run this website and tell them the request ID above.",
		},
		Unavailable: responseText{
			Title:    "Guard stepped away.",
			Message:  "This website’s security check isn’t working right now, so the page can’t open. The problem is on the website’s side, not with you or your device.",
			Step1:    "Wait a few minutes, then try once more. If you were filling in a form or paying, first check whether it already went through before sending it again.",
			Step2:    "If it still doesn’t work, contact the people who run this website and tell them the request ID below.",
			Footnote: "Clearing your browser data or changing your password will not fix this.",
		},
		InvalidRequest: responseText{
			Title:    "This request didn’t make the cut.",
			Message:  "The website couldn’t read this request. This can happen with an old or damaged link.",
			Step1:    "Open the website again from its home page and find the page from there.",
			Step2:    "If it keeps happening, contact the people who run this website and tell them the request ID below.",
			Footnote: "Waiting or refreshing will not fix this; the request itself needs to change.",
		},
		TooLarge: responseText{
			Title:    "That’s a bit much.",
			Message:  "What you tried to send — for example a file or a long form — is larger than this website allows.",
			Step1:    "Keep a copy of your work, then try a smaller file or fewer attachments.",
			Step2:    "If you need to send something this large, contact the people who run this website and tell them the request ID below.",
			Footnote: "Waiting or refreshing will not fix this; what you send needs to be smaller.",
		},
		ChallengeTitle:     "Verification required",
		ChallengeLead:      "Before you continue, this website needs a short check that you’re a real visitor. Often it runs by itself in a few seconds; sometimes you’ll need to click the box below to start it.",
		ChallengeHelp:      "Trouble verifying? Get help",
		ChallengeFootnote:  "If the check keeps failing, contact the people who run this website and tell them the request ID below.",
		ChallengeReady:     "Click the check above when you’re ready.",
		ChallengeRunning:   "Doing a little math. Heroic cape optional.",
		ChallengeFinishing: "Finishing the paperwork. Even robots have forms.",
		ChallengeFailed:    "Verification did not complete. Please retry.",
		ChallengeWarning:   "Sokol could not load its verification components from sokol-static.my-k.cloud or reach sokol.my-k.cloud. An ad blocker, privacy filter, DNS filter, or network policy may be a little too enthusiastic. Allow those domains, or disable the blocker for this site, and retry.",
		ChallengeNoScript:  "Verification needs JavaScript. Enable it for this website, then reload the page.",
	},
	"sl": {
		Help:       "Zakaj vidim to? Pomoč",
		RequestID:  "ID zahteve",
		RetryAfter: "Pred ponovnim poskusom počakajte vsaj {seconds} sekund.",
		Block: responseText{
			Title:    "Tokrat pa ne.",
			Message:  "Varnostni sistem te spletne strani je ustavil vaš obisk te strani. To ne pomeni, da ste naredili kaj narobe ali da je vaša naprava ogrožena.",
			Step1:    "Vrnite se in spletno stran znova odprite z njene domače strani.",
			Step2:    "Še vedno ne gre? Obrnite se na upravljavca te spletne strani – na primer po telefonu ali e-pošti – in mu sporočite spodnji ID zahteve.",
			Footnote: "Večkratno osveževanje strani ne bo pomagalo. Upravljavec spletne strani lahko z ID-jem zahteve zgoraj preveri, kaj se je zgodilo.",
		},
		RateLimit: responseText{
			Title:    "Počasi, počasi.",
			Message:  "V kratkem času je bilo s te internetne povezave odprtih preveč strani. Z vašo napravo je vse v redu – spletna stran potrebuje le kratek premor.",
			Step1:    "Nehajte osveževati stran in zaprite dodatne zavihke te spletne strani.",
			Step2:    "Počakajte minuto ali dve in poskusite še enkrat. Če je spodaj naveden čas čakanja, počakajte vsaj toliko.",
			Footnote: "Osveževanje med čakanjem lahko premor podaljša. Če se to ponavlja, se obrnite na upravljavca spletne strani in mu sporočite ID zahteve zgoraj.",
		},
		Unavailable: responseText{
			Title:    "Varnostnik je na odmoru.",
			Message:  "Varnostno preverjanje te spletne strani trenutno ne deluje, zato se stran ne more odpreti. Težava je na strani spletnega mesta, ne pri vas ali vaši napravi.",
			Step1:    "Počakajte nekaj minut in poskusite še enkrat. Če ste izpolnjevali obrazec ali plačevali, najprej preverite, ali je bilo že oddano, preden ga pošljete znova.",
			Step2:    "Če še vedno ne deluje, se obrnite na upravljavca spletne strani in mu sporočite spodnji ID zahteve.",
			Footnote: "Brisanje podatkov brskalnika ali menjava gesla tega ne bo odpravila.",
		},
		InvalidRequest: responseText{
			Title:    "Ta zahteva ni šla skozi.",
			Message:  "Spletna stran te zahteve ni mogla prebrati. To se lahko zgodi pri stari ali poškodovani povezavi.",
			Step1:    "Spletno stran znova odprite z njene domače strani in od tam poiščite želeno stran.",
			Step2:    "Če se to ponavlja, se obrnite na upravljavca spletne strani in mu sporočite spodnji ID zahteve.",
			Footnote: "Čakanje ali osveževanje tega ne bo odpravilo; spremeniti se mora sama zahteva.",
		},
		TooLarge: responseText{
			Title:    "To je pa malo preveč.",
			Message:  "To, kar ste poskušali poslati – na primer datoteka ali dolg obrazec –, je večje, kot dovoli ta spletna stran.",
			Step1:    "Shranite kopijo svojega dela, nato poskusite z manjšo datoteko ali manj priponkami.",
			Step2:    "Če morate poslati tako veliko vsebino, se obrnite na upravljavca spletne strani in mu sporočite spodnji ID zahteve.",
			Footnote: "Čakanje ali osveževanje tega ne bo odpravilo; poslana vsebina mora biti manjša.",
		},
		ChallengeTitle:     "Potrebno preverjanje",
		ChallengeLead:      "Preden nadaljujete, mora ta spletna stran na hitro preveriti, da ste resnični obiskovalec. Pogosto se preverjanje v nekaj sekundah izvede samo, včasih pa ga morate zagnati s klikom na polje spodaj.",
		ChallengeHelp:      "Težave s preverjanjem? Pomoč",
		ChallengeFootnote:  "Če preverjanje še vedno ne uspe, se obrnite na upravljavca spletne strani in mu sporočite spodnji ID zahteve.",
		ChallengeReady:     "Ko ste pripravljeni, kliknite preverjanje zgoraj.",
		ChallengeRunning:   "Malo računamo. Plašč superheroja ni obvezen.",
		ChallengeFinishing: "Urejamo še papirologijo. Tudi roboti imajo obrazce.",
		ChallengeFailed:    "Preverjanje se ni zaključilo. Poskusite znova.",
		ChallengeWarning:   "Sokol ni mogel naložiti komponent za preverjanje s sokol-static.my-k.cloud ali doseči sokol.my-k.cloud. Morda je blokator oglasov, zasebnostni filter, filter DNS ali omrežni pravilnik nekoliko preveč vnet. Dovolite te domene ali za to stran izklopite blokator in poskusite znova.",
		ChallengeNoScript:  "Za preverjanje je potreben JavaScript. Omogočite ga za to spletno stran in jo znova naložite.",
	},
	"de": {
		Help:       "Warum sehe ich das? Hilfe",
		RequestID:  "Anfrage-ID",
		RetryAfter: "Warten Sie mindestens {seconds} Sekunden, bevor Sie es erneut versuchen.",
		Block: responseText{
			Title:    "Nicht auf der Liste.",
			Message:  "Das Sicherheitssystem dieser Website hat Ihren Besuch dieser Seite gestoppt. Das bedeutet nicht, dass Sie etwas falsch gemacht haben oder Ihr Gerät gefährdet ist.",
			Step1:    "Gehen Sie zurück und öffnen Sie die Website erneut über ihre Startseite.",
			Step2:    "Immer noch blockiert? Wenden Sie sich an die Betreiber dieser Website – zum Beispiel per Telefon oder E-Mail – und nennen Sie die Anfrage-ID unten.",
			Footnote: "Wiederholtes Neuladen der Seite hilft nicht. Die Betreiber der Website können mit der Anfrage-ID oben prüfen, was passiert ist.",
		},
		RateLimit: responseText{
			Title:    "Immer mit der Ruhe.",
			Message:  "Über Ihre Internetverbindung wurden in kurzer Zeit zu viele Seiten geöffnet. Mit Ihrem Gerät ist alles in Ordnung – die Website braucht nur eine kurze Pause.",
			Step1:    "Laden Sie die Seite nicht immer wieder neu und schließen Sie zusätzliche Tabs dieser Website.",
			Step2:    "Warten Sie ein bis zwei Minuten und versuchen Sie es dann noch einmal. Wird unten eine Wartezeit angezeigt, warten Sie mindestens so lange.",
			Footnote: "Neuladen während der Wartezeit kann die Pause verlängern. Wenn das immer wieder passiert, wenden Sie sich an die Betreiber der Website und nennen Sie die Anfrage-ID oben.",
		},
		Unavailable: responseText{
			Title:    "Die Wache macht Pause.",
			Message:  "Die Sicherheitsprüfung dieser Website funktioniert gerade nicht, deshalb kann die Seite nicht geöffnet werden. Das Problem liegt bei der Website, nicht bei Ihnen oder Ihrem Gerät.",
			Step1:    "Warten Sie ein paar Minuten und versuchen Sie es dann noch einmal. Wenn Sie ein Formular ausgefüllt oder bezahlt haben, prüfen Sie zuerst, ob es bereits angekommen ist, bevor Sie es erneut senden.",
			Step2:    "Funktioniert es weiterhin nicht, wenden Sie sich an die Betreiber dieser Website und nennen Sie die Anfrage-ID unten.",
			Footnote: "Browserdaten zu löschen oder das Passwort zu ändern, behebt das nicht.",
		},
		InvalidRequest: responseText{
			Title:    "Diese Anfrage kam nicht durch.",
			Message:  "Die Website konnte diese Anfrage nicht lesen. Das kann bei einem alten oder beschädigten Link passieren.",
			Step1:    "Öffnen Sie die Website erneut über ihre Startseite und navigieren Sie von dort zur gewünschten Seite.",
			Step2:    "Wenn das immer wieder passiert, wenden Sie sich an die Betreiber dieser Website und nennen Sie die Anfrage-ID unten.",
			Footnote: "Warten oder Neuladen behebt das nicht; die Anfrage selbst muss sich ändern.",
		},
		TooLarge: responseText{
			Title:    "Das ist etwas viel.",
			Message:  "Was Sie senden wollten – zum Beispiel eine Datei oder ein langes Formular –, ist größer, als diese Website erlaubt.",
			Step1:    "Sichern Sie eine Kopie Ihrer Arbeit und versuchen Sie es mit einer kleineren Datei oder weniger Anhängen.",
			Step2:    "Wenn Sie etwas so Großes senden müssen, wenden Sie sich an die Betreiber dieser Website und nennen Sie die Anfrage-ID unten.",
			Footnote: "Warten oder Neuladen behebt das nicht; das Gesendete muss kleiner sein.",
		},
		ChallengeTitle:     "Überprüfung erforderlich",
		ChallengeLead:      "Bevor es weitergeht, muss diese Website kurz prüfen, ob Sie ein echter Besucher sind. Oft läuft die Prüfung in wenigen Sekunden von selbst; manchmal müssen Sie sie mit einem Klick auf das Feld unten starten.",
		ChallengeHelp:      "Probleme bei der Überprüfung? Hilfe",
		ChallengeFootnote:  "Schlägt die Prüfung weiter fehl, wenden Sie sich an die Betreiber der Website und nennen Sie die Anfrage-ID unten.",
		ChallengeReady:     "Klicken Sie auf die Prüfung oben, sobald Sie bereit sind.",
		ChallengeRunning:   "Ein bisschen Mathematik. Heldenumhang optional.",
		ChallengeFinishing: "Noch etwas Papierkram. Auch Roboter haben Formulare.",
		ChallengeFailed:    "Die Überprüfung wurde nicht abgeschlossen. Bitte versuchen Sie es erneut.",
		ChallengeWarning:   "Sokol konnte seine Prüfkomponenten nicht von sokol-static.my-k.cloud laden oder sokol.my-k.cloud nicht erreichen. Ein Werbeblocker, Datenschutzfilter, DNS-Filter oder eine Netzwerkrichtlinie ist womöglich etwas zu eifrig. Erlauben Sie diese Domains oder deaktivieren Sie den Blocker für diese Website und versuchen Sie es erneut.",
		ChallengeNoScript:  "Die Überprüfung benötigt JavaScript. Aktivieren Sie es für diese Website und laden Sie die Seite neu.",
	},
	"hr": {
		Help:       "Zašto ovo vidim? Pomoć",
		RequestID:  "ID zahtjeva",
		RetryAfter: "Pričekajte barem {seconds} sekundi prije ponovnog pokušaja.",
		Block: responseText{
			Title:    "Ne ovaj put.",
			Message:  "Sigurnosni sustav ove web-stranice zaustavio je vaš posjet ovoj stranici. To ne znači da ste nešto pogriješili ili da je vaš uređaj ugrožen.",
			Step1:    "Vratite se i ponovno otvorite web-stranicu s njezine početne stranice.",
			Step2:    "I dalje ne radi? Obratite se onima koji vode ovu web-stranicu – primjerice telefonom ili e-poštom – i navedite ID zahtjeva u nastavku.",
			Footnote: "Uzastopno osvježavanje stranice neće pomoći. Vlasnici web-stranice mogu pomoću ID-a zahtjeva iznad provjeriti što se dogodilo.",
		},
		RateLimit: responseText{
			Title:    "Polako, polako.",
			Message:  "S vaše internetske veze otvoreno je previše stranica u kratkom vremenu. S vašim uređajem je sve u redu – web-stranici treba samo kratka stanka.",
			Step1:    "Prestanite osvježavati stranicu i zatvorite dodatne kartice ove web-stranice.",
			Step2:    "Pričekajte minutu-dvije pa pokušajte još jednom. Ako je ispod navedeno vrijeme čekanja, pričekajte barem toliko.",
			Footnote: "Osvježavanje tijekom čekanja može produljiti stanku. Ako se to ponavlja, obratite se onima koji vode web-stranicu i navedite ID zahtjeva iznad.",
		},
		Unavailable: responseText{
			Title:    "Čuvar je na pauzi.",
			Message:  "Sigurnosna provjera ove web-stranice trenutačno ne radi pa se stranica ne može otvoriti. Problem je na strani web-stranice, a ne kod vas ili vašeg uređaja.",
			Step1:    "Pričekajte nekoliko minuta pa pokušajte još jednom. Ako ste ispunjavali obrazac ili plaćali, prije ponovnog slanja provjerite je li već prošlo.",
			Step2:    "Ako i dalje ne radi, obratite se onima koji vode ovu web-stranicu i navedite ID zahtjeva u nastavku.",
			Footnote: "Brisanje podataka preglednika ili promjena lozinke to neće riješiti.",
		},
		InvalidRequest: responseText{
			Title:    "Ovaj zahtjev nije prošao.",
			Message:  "Web-stranica nije mogla pročitati ovaj zahtjev. To se može dogoditi kod stare ili oštećene poveznice.",
			Step1:    "Ponovno otvorite web-stranicu s njezine početne stranice i od tamo pronađite željenu stranicu.",
			Step2:    "Ako se to ponavlja, obratite se onima koji vode ovu web-stranicu i navedite ID zahtjeva u nastavku.",
			Footnote: "Čekanje ili osvježavanje to neće riješiti; mora se promijeniti sam zahtjev.",
		},
		TooLarge: responseText{
			Title:    "To je malo previše.",
			Message:  "Ono što ste pokušali poslati – primjerice datoteka ili dugačak obrazac – veće je nego što ova web-stranica dopušta.",
			Step1:    "Spremite kopiju svog rada pa pokušajte s manjom datotekom ili manje privitaka.",
			Step2:    "Ako morate poslati nešto ovako veliko, obratite se onima koji vode ovu web-stranicu i navedite ID zahtjeva u nastavku.",
			Footnote: "Čekanje ili osvježavanje to neće riješiti; ono što šaljete mora biti manje.",
		},
		ChallengeTitle:     "Potrebna provjera",
		ChallengeLead:      "Prije nastavka ova web-stranica mora kratko provjeriti jeste li stvarni posjetitelj. Provjera se često sama obavi za nekoliko sekundi, a ponekad je trebate pokrenuti klikom na polje ispod.",
		ChallengeHelp:      "Problemi s provjerom? Pomoć",
		ChallengeFootnote:  "Ako provjera i dalje ne uspijeva, obratite se onima koji vode web-stranicu i navedite ID zahtjeva u nastavku.",
		ChallengeReady:     "Kliknite provjeru iznad kad budete spremni.",
		ChallengeRunning:   "Malo računamo. Herojski plašt nije obavezan.",
		ChallengeFinishing: "Sređujemo papirologiju. I roboti imaju obrasce.",
		ChallengeFailed:    "Provjera nije dovršena. Pokušajte ponovno.",
		ChallengeWarning:   "Sokol nije mogao učitati komponente za provjeru sa sokol-static.my-k.cloud ni dohvatiti sokol.my-k.cloud. Blokator oglasa, filtar privatnosti, DNS filtar ili mrežno pravilo možda su malo prerevni. Dopustite te domene ili isključite blokator za ovu stranicu pa pokušajte ponovno.",
		ChallengeNoScript:  "Za provjeru je potreban JavaScript. Omogućite ga za ovu web-stranicu pa ponovno učitajte stranicu.",
	},
	"it": {
		Help:       "Perché vedo questa pagina? Aiuto",
		RequestID:  "ID richiesta",
		RetryAfter: "Attendi almeno {seconds} secondi prima di riprovare.",
		Block: responseText{
			Title:    "Non in lista.",
			Message:  "Il sistema di sicurezza di questo sito ha bloccato la tua visita a questa pagina. Questo non significa che tu abbia fatto qualcosa di sbagliato o che il tuo dispositivo sia a rischio.",
			Step1:    "Torna indietro e prova ad aprire di nuovo il sito dalla sua pagina iniziale.",
			Step2:    "Ancora bloccato? Contatta chi gestisce questo sito – ad esempio per telefono o e-mail – e comunica l’ID richiesta qui sotto.",
			Footnote: "Ricaricare la pagina più volte non serve. I gestori del sito possono usare l’ID richiesta qui sopra per verificare cosa è successo.",
		},
		RateLimit: responseText{
			Title:    "Piano, piano.",
			Message:  "Dalla tua connessione internet sono state aperte troppe pagine in poco tempo. Il tuo dispositivo non ha problemi: il sito ha solo bisogno di una breve pausa.",
			Step1:    "Smetti di ricaricare la pagina e chiudi le schede in più di questo sito.",
			Step2:    "Attendi un paio di minuti, poi riprova una volta. Se qui sotto è indicato un tempo di attesa, attendi almeno quel tempo.",
			Footnote: "Ricaricare durante l’attesa può allungare la pausa. Se succede spesso, contatta chi gestisce il sito e comunica l’ID richiesta qui sopra.",
		},
		Unavailable: responseText{
			Title:    "La guardia è in pausa.",
			Message:  "Il controllo di sicurezza di questo sito al momento non funziona, quindi la pagina non può aprirsi. Il problema è del sito, non tuo né del tuo dispositivo.",
			Step1:    "Attendi qualche minuto, poi riprova una volta. Se stavi compilando un modulo o pagando, controlla prima se è già andato a buon fine prima di inviarlo di nuovo.",
			Step2:    "Se continua a non funzionare, contatta chi gestisce questo sito e comunica l’ID richiesta qui sotto.",
			Footnote: "Cancellare i dati del browser o cambiare la password non risolve il problema.",
		},
		InvalidRequest: responseText{
			Title:    "Questa richiesta non è passata.",
			Message:  "Il sito non è riuscito a leggere questa richiesta. Può succedere con un link vecchio o danneggiato.",
			Step1:    "Apri di nuovo il sito dalla sua pagina iniziale e raggiungi da lì la pagina che cercavi.",
			Step2:    "Se succede di nuovo, contatta chi gestisce questo sito e comunica l’ID richiesta qui sotto.",
			Footnote: "Attendere o ricaricare non risolve il problema: è la richiesta stessa che deve cambiare.",
		},
		TooLarge: responseText{
			Title:    "Un po’ troppo.",
			Message:  "Ciò che hai provato a inviare – ad esempio un file o un modulo lungo – è più grande di quanto questo sito consenta.",
			Step1:    "Salva una copia del tuo lavoro, poi prova con un file più piccolo o meno allegati.",
			Step2:    "Se devi inviare qualcosa di così grande, contatta chi gestisce questo sito e comunica l’ID richiesta qui sotto.",
			Footnote: "Attendere o ricaricare non risolve il problema: ciò che invii deve essere più piccolo.",
		},
		ChallengeTitle:     "Verifica richiesta",
		ChallengeLead:      "Prima di continuare, questo sito deve verificare rapidamente che tu sia un visitatore reale. Spesso il controllo parte da solo e dura pochi secondi; a volte devi avviarlo cliccando sul riquadro qui sotto.",
		ChallengeHelp:      "Problemi con la verifica? Aiuto",
		ChallengeFootnote:  "Se la verifica continua a non riuscire, contatta chi gestisce il sito e comunica l’ID richiesta qui sotto.",
		ChallengeReady:     "Clicca sulla verifica qui sopra quando sei pronto.",
		ChallengeRunning:   "Un po’ di matematica. Mantello da supereroe facoltativo.",
		ChallengeFinishing: "Sbrighiamo le ultime pratiche. Anche i robot hanno i loro moduli.",
		ChallengeFailed:    "La verifica non è stata completata. Riprova.",
		ChallengeWarning:   "Sokol non è riuscito a caricare i componenti di verifica da sokol-static.my-k.cloud o a raggiungere sokol.my-k.cloud. Un ad blocker, un filtro privacy, un filtro DNS o una policy di rete potrebbe essere un po’ troppo zelante. Consenti questi domini o disattiva il blocco per questo sito e riprova.",
		ChallengeNoScript:  "La verifica richiede JavaScript. Attivalo per questo sito e ricarica la pagina.",
	},
}
