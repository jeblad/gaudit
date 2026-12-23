;; SPDX-License-Identifier: GPL-3.0-only
;; File Sharing: the report on the collection ("gaudit-orchestrator p2p quick|full").
;;
;; Evaluated by gaudit-engine in (ice-9 sandbox): pure bindings only, no I/O.
;; The input is data, never code:
;;
;;   (input (system ...) (level "...")
;;          (collection (fs-client (id "...") (running 0|1) (autostart 0|1) (read 0|1|2) (forward 0|1|2)
;;                                 (remote 0|1|2) (password 0|1|2|3) (folder "...")) ...
;;                      (fs-share (client "...") (path "...")) ...
;;                      (fs-adhoc (id "...") (running 0|1) (autostart 0|1)) ...
;;                      (fs-tunnel (program "...") (system 0|1)) ...
;;                      (fs-secret (path "...") (reason "...") (client "...")) ...
;;                      (fs-secret-scan (folders N) (found N) (more 0|1))
;;                      (fs-end (clients N) (shares N) (more 0|1))))
;;
;; Standing file sharing, straight with strangers on the internet:
;; who can reach what, as facts. Control from the network
;; without a password, or with a password everyone knows, a tunnel that
;; makes something here reachable from the internet, and a secret in what
;; is shared are warnings, also on Home. Control with a password (sent
;; unencrypted), a port opened in the router by the program itself (UPnP,
;; NAT-PMP), folders chosen to share, and an interactive tool that
;; starts at login are recommendations. Interactive tools (between two
;; parties, meeting through a rendezvous) are otherwise facts: they share
;; nothing on their own. Texts
;; are English msgids in the plugin's own text domain (G_, and N_ for a
;; singular and plural pair).

(define (field item key)
  (let ((entry (assq key (cdr item))))
    (and entry (cadr entry))))

(define (section-of input key)
  (let ((entry (assq key (cdr input))))
    (if entry (cdr entry) '())))

(define (numbered items)
  (let loop ((items items) (n 0) (acc '()))
    (if (null? items)
        (reverse acc)
        (loop (cdr items) (+ n 1) (cons (cons n (car items)) acc)))))

(define (keep pred lst)
  (cond ((null? lst) '())
        ((pred (car lst)) (cons (car lst) (keep pred (cdr lst))))
        (else (keep pred (cdr lst)))))

(define (of-kind head entries) (keep (lambda (e) (eq? (car (cdr e)) head)) entries))

(define (msg text . args) (cons 'msg (cons text args)))
(define (msgn forms n . args) (cons 'msgn (append forms (cons n args))))

(define (row verdict title subtitle . more)
  (append (list 'row (list 'verdict verdict) (list 'title title) (list 'subtitle subtitle)) more))

(define (section title description . extra)
  ;; extra: (summary MSG), Home's subtitle while all in it is fine.
  (append (list 'section (list 'title (msg title)) (list 'description (msg description))) extra))

(define (on? a key) (= (field a key) 1))

;; Names as the programs call themselves: never translated.
(define (client-name id)
  (cond ((equal? id "qbittorrent") "qBittorrent")
        ((equal? id "qbittorrent-nox") "qBittorrent (nox)")
        ((equal? id "transmission") "Transmission")
        ((equal? id "transmission-daemon") "transmission-daemon")
        ((equal? id "deluge") "Deluge")
        ((equal? id "deluge-web") "Deluge Web")
        ((equal? id "nicotine") "Nicotine+")
        ((equal? id "ktorrent") "KTorrent")
        ((equal? id "fragments") "Fragments")
        (else id)))

(define (adhoc-name id)
  (cond ((equal? id "warp") "Warp")
        ((equal? id "wormhole") "magic-wormhole")
        ((equal? id "croc") "croc")
        ((equal? id "warpinator") "Warpinator")
        ((equal? id "localsend") "LocalSend")
        ((equal? id "onionshare") "OnionShare")
        (else id)))

(define (active? c) (or (on? c 'running) (on? c 'autostart)))
(define (open-control? c) (and (on? c 'remote) (= (field c 'password) 0)))
(define (default-password? c) (= (field c 'password) 3))
(define (warned? c) (and (active? c) (or (open-control? c) (default-password? c))))

;; Each fact twice: to start a subtitle (a capital) and to follow " · ".
(define (facts c)
  (let ((folder (field c 'folder)))
    (append
     (cond ((on? c 'running) (list (msg (G_ "running now"))))
           (else '()))
     (if (on? c 'autostart)
         (list (msg (G_ "starts at login")))
         '())
     (if (not (active? c))
         (list (msg (G_ "installed, not running")))
         '())
     (cond ((default-password? c)
            (list (msg (G_ "its web page has the default password, which everyone can look up"))))
           ((open-control? c)
            (list (msg (G_ "anyone on the network can control it, without a password"))))
           ((on? c 'remote)
            (list (msg (G_ "can be controlled from the network, with a password sent unencrypted"))))
           (else '()))
     (if (on? c 'forward)
         (list (msg (G_ "opens its port in the router by itself, so it can be reached from the internet")))
         '())
     (if (and (active? c) (not (equal? folder "")))
         (list (msg (G_ "shares what it has downloaded, from {folder}, while it seeds") (list 'folder folder)))
         '())
     (cond ((= (field c 'read) 2)
            (list (msg (G_ "its settings could not be read"))))
           ((= (field c 'remote) 2)
            (list (msg (G_ "its settings are not read"))))
           (else '())))))

;; A fragment is kept once, in lower case; the one that comes first gets its
;; capital from the GUI, after the translation (an `upcase` message).
(define (cap m) (list 'upcase m))

(define (join-msgs parts)
  (cond ((null? (cdr parts)) (cap (car parts)))
        (else (cons 'join (cons (cap (car parts)) (cdr parts))))))

(define (client-row entry)
  (let* ((n (car entry)) (c (cdr entry))
         (verdict (cond ((warned? c) 'warning)
                        ((and (active? c) (= (field c 'read) 2)) 'unknown)
                        ((and (active? c) (or (on? c 'remote) (on? c 'forward))) 'advice)
                        (else 'ok)))
         (fix (cond ((and (active? c) (on? c 'remote)) 'remote)
                    ((and (active? c) (on? c 'forward)) 'forward)
                    (else #f))))
    (apply row verdict (list 'text (client-name (field c 'id))) (join-msgs (facts c))
           (append (if fix (list (list 'fix fix (list 'item n))) '())
                   (if (warned? c)
                       (list (list 'short (msg (G_ "{client} can be controlled by others")
                                               (list 'client (list 'text (client-name (field c 'id)))))))
                       '())))))

(define (share-row entry)
  (let ((n (car entry)) (s (cdr entry)))
    (row 'advice (list 'text (field s 'path))
         (msg (G_ "Shared by {client} with everyone on its network") (list 'client (client-name (field s 'client))))
         (list 'fix 'share (list 'item n)))))

(define (adhoc-row entry)
  (let* ((n (car entry)) (a (cdr entry)) (id (field a 'id))
         (listens (or (equal? id "warpinator") (equal? id "localsend")))
         (what (cond ((equal? id "warp") (msg (G_ "Sends files to someone you give a code")))
                     ((equal? id "wormhole") (msg (G_ "Sends files to someone you give a code")))
                     ((equal? id "croc") (msg (G_ "Sends files to someone you give a code")))
                     ((equal? id "onionshare") (msg (G_ "Shares over Tor while you share, then stops")))
                     (else (msg (G_ "Sends files on the local network while it runs"))))))
    (if (and listens (on? a 'autostart))
        (row 'advice (list 'text (adhoc-name id))
             (list 'join what (msg (G_ "starts at login, so it listens all the time")))
             (list 'fix 'adhoc (list 'item n)))
        (row 'ok (list 'text (adhoc-name id))
             (if (on? a 'running)
                 (list 'join what (msg (G_ "running now")))
                 what)))))

(define (tunnel-row entry)
  (let ((n (car entry)) (t (cdr entry)))
    (row 'warning (list 'text (field t 'program))
         (if (on? t 'system)
             (msg (G_ "A system service, started with the computer, makes something here reachable from the internet"))
             (msg (G_ "Running now, it makes something on this computer reachable from the internet")))
         (list 'fix 'tunnel (list 'item n)))))

(define (secret-row entry total)
  (let ((n (car entry)) (s (cdr entry)))
    (row 'warning (list 'text (field s 'path))
         (msg (G_ "Looks like a secret, in what {client} shares") (list 'client (client-name (field s 'client))))
         (list 'fix 'secret (list 'item n))
         ;; Home says how many, said once.
         (list 'short (msgn (N_ "{n} secret lies in what is shared" "{n} secrets lie in what is shared")
                            total (list 'n total))))))

(define (report input)
  (let* ((entries (numbered (section-of input 'collection)))
         (clients (of-kind 'fs-client entries))
         (shares (of-kind 'fs-share entries))
         (adhocs (of-kind 'fs-adhoc entries))
         (tunnels (of-kind 'fs-tunnel entries))
         (secrets (of-kind 'fs-secret entries))
         (warned (keep (lambda (e) (warned? (cdr e))) clients))
         (problems (+ (length warned) (length tunnels) (length secrets))))
    (append
     (list (list 'report
                 (list 'verdict (if (> problems 0) 'warning 'ok))
                 (list 'title (cond ((> problems 0)
                                     (msgn (N_ "{n} thing needs attention" "{n} things need attention")
                                           problems (list 'n problems)))
                                    ((null? clients) (msg (G_ "No file sharing programs found")))
                                    (else (msg (G_ "No file sharing program can be controlled by others")))))
                 (list 'description (msg (G_ "The program looks for the file sharing programs it knows, and says who can control them, what they share, and what makes this computer reachable from the internet.")))
                     (list 'lead (if (and (null? clients) (null? shares) (null? secrets) (null? tunnels) (null? adhocs))
                                 (msg (G_ "Nothing is listed, since none of these programs was found, and no [[tunnel|Glossary#tunnel]] makes this computer reachable from the internet."))
                                 (msg (G_ "The programs found come first, then what they share, and last any [[tunnels|Glossary#tunnel]] and interactive transfers."))))))
     ;; Why it matters.
     (list (list 'note (msg (G_ "Programs that share straight with others on the internet keep doing so for as long as they run, often from the moment you log in. Whatever they share, anyone on their network can fetch.")) (list 'more "File-Sharing")))
     (if (pair? clients)
         (cons (section (G_ "Programs That Share")
                        (G_ "They share with strangers on the internet for as long as they run, and many start at login.")
                        (list 'summary (msg (G_ "No file sharing program can be controlled by others"))))
               (map client-row clients))
         '())
     (if (pair? shares)
         (cons (list 'section (list 'title (msg (G_ "Folders Chosen to Share")))
                     (list 'description (msg (G_ "Everyone on the program's network can browse these folders and fetch what is in them."))))
               (map share-row shares))
         '())
     (if (pair? secrets)
         (cons (list 'section (list 'title (msg (G_ "Secrets in What Is Shared")))
                     (list 'description (msg (G_ "Files that look like [[key files|Glossary#key-file]] or stored logins, in a folder a program shares."))))
               (map (lambda (e) (secret-row e (length secrets))) secrets))
         '())
     (if (pair? tunnels)
         (cons (list 'section (list 'title (msg (G_ "Tunnels")))
                     (list 'description (msg (G_ "A [[tunnel|Glossary#tunnel]] makes a service on this computer reachable from the internet, past the router and its firewall."))) (list 'more "File-Sharing-Tunnels"))
               (map tunnel-row tunnels))
         '())
     (if (pair? adhocs)
         (cons (section (G_ "Interactive Transfers")
                        (G_ "Tools that send files interactively between two parties. The two meet through a rendezvous, and what they do then is up to them. The tools share nothing on their own, unless they keep running.")
                        (list 'summary (msg (G_ "They share nothing on their own"))))
               (map adhoc-row adhocs))
         '()))))
