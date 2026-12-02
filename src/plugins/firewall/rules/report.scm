;; SPDX-License-Identifier: GPL-3.0-only
;; Firewall: the report on the collection ("gaudit-orchestrator firewall
;; quick", and at the Normal level the helper's check of the rules).
;;
;; Evaluated by gaudit-engine in (ice-9 sandbox): pure bindings only, no I/O.
;; The input is data, never code:
;;
;;   (input (system (host "...") (distro "...") (backend "..."))
;;          (level "...")
;;          (collection (fw-program (id "ufw"|"firewalld"|"nftables") (installed 0|1)
;;                                  (on 0|1|2) (ipv6 0|1|2)) ...
;;                      (fw-tool (id "gufw"|"firewall-config"|"plasma-firewall")) ...
;;                      (fw-service (id "...")) ...  (fw-lan (net "...")) ...
;;                      (fw-listening (status 0|1) (services N) (own N) (ssh 0|1))
;;                      (fw-end (programs N) (ipv6-used 0|1))
;;                      [(firewall (verdict V) (tables N) (input-chains N) (input-drop N)
;;                                 (input-rules N) (rules N) (legacy N) (ipv4 0|1) (ipv6 0|1)
;;                                 (ipv6-used 0|1) (unread N) (listening N))]))
;;
;; on: the program's own settings switch it on at start-up (2: could not be
;; read); ipv6: ufw's IPV6 setting (2: not known, or not ufw). The firewall
;; line comes from the helper, as root: ipv4 and ipv6 say whether incoming
;; traffic of that family meets a chain that turns away what no rule lets
;; in (see src/plugins/firewall/helper/nft.h); its verdict is the
;; orchestrator's and is not used here.
;;
;; The rules, when read, decide: each family for itself, and IPv6 only when
;; the computer has an IPv6 address besides loopback. Without them (Quick),
;; how the programs are set up is the best answer there is, and the report
;; says that it is not the rules. Which ports the rules let in is not
;; judged. Texts are English msgids in the plugin's own text domain (G_,
;; and N_ for a singular and plural pair), with {key} placeholders.

;; --- Reading the input ---------------------------------------------------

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

(define (first-with head entries)
  (cond ((null? entries) #f)
        ((eq? (car (cdar entries)) head) (car entries))
        (else (first-with head (cdr entries)))))

(define (msg text . args) (cons 'msg (cons text args)))
(define (msgn forms n . args) (cons 'msgn (append forms (cons n args))))

(define (row verdict title subtitle . more)
  (append (list 'row (list 'verdict verdict) (list 'title title) (list 'subtitle subtitle)) more))

(define (section title description . extra)
  ;; extra: (summary MSG), Home's subtitle while all in it is fine; (info),
  ;; a group of facts only, with no row on Home; or #f.
  (append (list 'section (list 'title (msg title)) (list 'description (msg description)))
          (keep (lambda (x) x) extra)))

;; A row with its few words for its group's row on Home.
(define (with-short r m) (append r (list (list 'short m))))

(define (fix id n) (list 'fix id (list 'item n)))

;; --- The programs ----------------------------------------------------------

(define (program-name p)
  (let ((id (field p 'id)))
    (cond ((equal? id "ufw") (list 'text "ufw"))
          ((equal? id "firewalld") (list 'text "firewalld"))
          (else (msg (G_ "nftables, set up by hand"))))))

(define (switchable? p)
  (not (equal? (field p 'id) "nftables")))

;; ufw on in its own setting while its service does not start (John,
;; 2026-11-30): nothing loads its rules then.
(define (unit-off? p)
  (and (equal? (field p 'id) "ufw") (= (field p 'on) 1) (eqv? (field p 'unit) 0)))

;; The program a graphical tool sets up; #f for one that sets up either.
(define (tool-program id)
  (cond ((equal? id "gufw") "ufw")
        ((equal? id "firewall-config") "firewalld")
        (else #f)))

;; A program's row. Once the rules are read, they are the answer, and a
;; program switched off is only how it is set up; before that, a program
;; switched off is the finding.
(define (program-row entry rules-known used)
  (let* ((n (car entry)) (p (cdr entry)) (on (field p 'on)))
    (cond ((unit-off? p)
           (with-short
            (row 'warning (program-name p)
                 (msg (G_ "Switched on in its own setting, but its service does not start, so nothing loads its rules"))
                 (fix 'enable n))
            (msg (G_ "{program} does not start with the computer") (list 'program (program-name p)))))
          ((and (= on 1) (= (field p 'ipv6) 0) used)
           ;; ufw's own setting leaves IPv6 out; the rules, when read, say
           ;; it again in their own row.
           (if rules-known
               (row 'ok (program-name p) (msg (G_ "Switched on at start-up, for IPv4 only")))
               (with-short
                (row 'warning (program-name p) (msg (G_ "Switched on at start-up, but its own setting leaves IPv6 out"))
                     (fix 'ipv6 n))
                (msg (G_ "{program} leaves IPv6 out") (list 'program (program-name p))))))
          ((and (= on 1) (switchable? p))
           (row 'ok (program-name p) (msg (G_ "Switched on at start-up"))))
          ;; By hand, only its rules tell whether it filters.
          ((and (= on 1) rules-known)
           (row 'ok (program-name p) (msg (G_ "Its rules are loaded at start-up, from /etc/nftables.conf"))))
          ((= on 1)
           (with-short
            (row 'unknown (program-name p)
                 (msg (G_ "Its rules are loaded at start-up, from /etc/nftables.conf; whether they filter is checked at the Normal level")))
            (msg (G_ "Whether its rules filter is checked at the Normal level"))))
          ((= on 2)
           (with-short (row 'unknown (program-name p) (msg (G_ "Its settings could not be read")))
                       (msg (G_ "The settings of {program} could not be read") (list 'program (program-name p)))))
          (rules-known
           (row 'ok (program-name p) (msg (G_ "Installed, switched off"))))
          (else
           (with-short (row 'warning (program-name p) (msg (G_ "Installed, but switched off")) (fix 'enable n))
                       (msg (G_ "{program} is switched off") (list 'program (program-name p))))))))

;; --- The rules -------------------------------------------------------------

(define (family-row label covered used enable hidden short)
  (cond (covered
         (row 'ok label (msg (G_ "Incoming connections are turned away unless a rule allows them"))))
        ((not used)
         (row 'ok label (msg (G_ "This computer has no IPv6 address besides loopback, so nothing reaches it this way"))))
        (hidden
         (with-short (row 'unknown label (msg (G_ "Not filtered by the rules the program can read")))
                     (msg (G_ "Not all the rules could be read"))))
        (else
         (with-short (apply row 'warning label (msg (G_ "Incoming connections are not filtered")) enable)
                     short))))

(define (listening-text l)
  (cond ((not l) (msg (G_ "It could not be determined which services are listening")))
        ((= (field l 'status) 1) (msg (G_ "It could not be determined which services are listening")))
        ((= (field l 'services) 0)
         (msg (G_ "Nothing listens for connections from the network right now")))
        (else
         (msgn (N_ "{n} service listens for connections from the network"
                   "{n} services listen for connections from the network")
               (field l 'services) (list 'n (field l 'services))))))

(define (listening-row l)
  (let ((text (listening-text l)))
    (cond ((or (not l) (= (field l 'status) 1))
           (row 'unknown (msg (G_ "Network services")) text))
          ((or (= (field l 'services) 0) (= (field l 'own) 0))
           (row 'ok (msg (G_ "Network services")) text))
          (else
           (row 'ok (msg (G_ "Network services"))
                (msg (G_ "{services} · {own} of them under your account")
                     (list 'services text)
                     (list 'own (field l 'own))))))))

;; --- The report ------------------------------------------------------------

;; The services the collection knows, as their makers call them.
(define (service-name id)
  (cond ((equal? id "ssh") "SSH")
        ((equal? id "kdeconnect") "KDE Connect")
        ((equal? id "gsconnect") "GSConnect")
        ((equal? id "syncthing") "Syncthing")
        (else id)))

;; Names as the programs call themselves: never translated.
(define (tool-name id)
  (cond ((equal? id "gufw") "Gufw")
        ((equal? id "firewall-config") "firewall-config")
        ((equal? id "plasma-firewall") "KDE Firewall")
        (else id)))

(define (report input)
  (let* ((entries (numbered (section-of input 'collection)))
         (end-entry (first-with 'fw-end entries))
         (end (and end-entry (cdr end-entry)))
         (programs (keep (lambda (e) (eq? (car (cdr e)) 'fw-program)) entries))
         (switchable (keep (lambda (e) (switchable? (cdr e))) programs))
         (tools (keep (lambda (e) (eq? (car (cdr e)) 'fw-tool)) entries))
         (services (keep (lambda (e) (eq? (car (cdr e)) 'fw-service)) entries))
         (l-entry (first-with 'fw-listening entries))
         (l (and l-entry (cdr l-entry)))
         (fw-entry (first-with 'firewall entries))
         (fw (and fw-entry (cdr fw-entry)))
         (used (and end (= (field end 'ipv6-used) 1)))
         (on (keep (lambda (e) (and (= (field (cdr e) 'on) 1) (not (unit-off? (cdr e))))) programs))
         ;; More than one switched on (John, 2026-11-30): they write over each
         ;; other's rules.
         (two (and (pair? on) (pair? (cdr on))))
         (on-switchable (keep (lambda (e) (switchable? (cdr e))) on))
         (unreadable (keep (lambda (e) (= (field (cdr e) 'on) 2)) programs))
         (ufw (let ((u (keep (lambda (e) (equal? (field (cdr e) 'id) "ufw")) programs)))
                (if (null? u) #f (car u))))
         ;; What switches a firewall on, or leads to choosing one.
         (enable (cond ((not (null? on-switchable)) '())
                       ((not (null? switchable)) (list (fix 'enable (car (car switchable)))))
                       (end-entry (list (fix 'choose (car end-entry))))
                       (else '())))
         (v4 (and fw (= (field fw 'ipv4) 1)))
         (v6 (and fw (= (field fw 'ipv6) 1)))
         (hidden (and fw (or (> (field fw 'legacy) 0) (> (field fw 'unread) 0))))
         ;; The IPv6 fix: ufw's own setting, when that is what is off.
         (ipv6-fix (if (and ufw (= (field (cdr ufw) 'ipv6) 0) (= (field (cdr ufw) 'on) 1))
                       (list (fix 'ipv6 (car ufw)))
                       '()))
         (verdict
          (cond ((not end) 'unknown)
                (two 'warning)
                (fw (cond ((and v4 (or v6 (not used))) 'ok)
                          (hidden 'unknown)
                          (else 'warning)))
                ((and (not (null? on-switchable)) (null? (cdr on-switchable)) (pair? ipv6-fix) used)
                 'warning)
                ((not (null? on-switchable)) 'ok)
                ((not (null? unreadable)) 'unknown)
                ((not (null? on)) 'unknown)   ; nftables by hand: only its rules tell
                (else 'warning)))
         (title
          (cond ((not end) (msg (G_ "The firewall could not be checked")))
                (two (msg (G_ "Two firewalls are switched on")))
                (fw (cond ((eq? verdict 'ok) (msg (G_ "The firewall is filtering incoming traffic")))
                          ((eq? verdict 'unknown) (msg (G_ "The firewall could not be checked fully")))
                          ((and v4 (not v6)) (msg (G_ "Incoming IPv6 traffic is not filtered")))
                          ((and v6 (not v4)) (msg (G_ "Incoming IPv4 traffic is not filtered")))
                          (else (msg (G_ "No firewall is filtering incoming traffic")))))
                ((and (eq? verdict 'warning) (pair? on-switchable))
                 (msg (G_ "Incoming IPv6 traffic is not filtered")))
                ((not (null? on-switchable))
                 (msg (G_ "{program} is switched on") (list 'program (program-name (cdr (car on-switchable))))))
                ((not (null? unreadable)) (msg (G_ "The firewall's settings could not be read")))
                ((not (null? on)) (msg (G_ "nftables is set up by hand")))
                ((and ufw (unit-off? (cdr ufw)))
                 (msg (G_ "{program} does not start with the computer") (list 'program (program-name (cdr ufw)))))
                ((not (null? switchable))
                 (msg (G_ "{program} is installed, but switched off")
                      (list 'program (program-name (cdr (car switchable))))))
                (else (msg (G_ "No firewall program found"))))))
    (if (not end)
        (list (list 'report (list 'verdict 'unknown) (list 'title title)
                    (list 'description (msg (G_ "Nothing is known about the firewall.")))))
        (append
         (list (list 'report (list 'verdict verdict) (list 'title title)
                     (list 'description
                           (msg (G_ "A firewall decides which connections from other computers may reach this one. Having one installed is not enough: it also has to be switched on.")))))
         ;; One group per question, each one row on Home (John, 2026-11-29).
         (if fw
             (list (section (G_ "Incoming Traffic")
                            (G_ "The rules the computer is using right now, whichever program set them up. IPv4 and IPv6 are the two ways other computers reach this one, and each needs its own filtering.")
                            (list 'summary (msg (G_ "Turned away unless a rule allows them"))))
                   (family-row (msg (G_ "IPv4")) v4 #t (if v6 '() enable) hidden
                               (msg (G_ "IPv4 is not filtered")))
                   (family-row (msg (G_ "IPv6")) v6 used (if v4 ipv6-fix enable) hidden
                               (msg (G_ "IPv6 is not filtered"))))
             '())
         (list (section (G_ "Firewall Programs")
                        (G_ "The programs that set up the firewall, and whether their own settings switch them on.")
                        (cond ((null? on-switchable) #f)
                              (fw (list 'summary (msg (G_ "{program} is switched on")
                                                      (list 'program (program-name (cdr (car on-switchable)))))))
                              (else (list 'summary
                                          (msg (G_ "{program} is switched on · its rules are checked at the Normal level")
                                               (list 'program (program-name (cdr (car on-switchable))))))))))
         (cond ((and (null? programs) (eq? verdict 'ok))
                (list (row 'ok (msg (G_ "No known firewall program"))
                           (msg (G_ "The rules are set up some other way")))))
               ((and (null? programs) hidden)
                (list (row 'unknown (msg (G_ "No known firewall program"))
                           (msg (G_ "The rules may be set up some other way")))))
               ((null? programs)
                (list (apply row 'warning (msg (G_ "No firewall program found"))
                             (msg (G_ "Neither ufw nor firewalld is installed"))
                             (if end-entry (list (fix 'choose (car end-entry))) '()))))
               (else '()))
         (if (null? programs)
             '()
             (map (lambda (e) (program-row e (and fw #t) used)) programs))
         (if two
             (list (with-short
                    (apply row 'warning (msg (G_ "Two firewalls are switched on"))
                           (msg (G_ "{a} and {b} write over each other's rules, and which hold after a restart depends on which starts last; keep one")
                                (list 'a (program-name (cdr (car on)))) (list 'b (program-name (cdr (cadr on)))))
                           (if end-entry (list (fix 'two (car end-entry))) '()))
                    (msg (G_ "Two firewalls are switched on"))))
             '())
         ;; A graphical program to see and change the rules (John,
         ;; 2026-11-21/22): a recommendation while ufw or firewalld is there
         ;; and none is, a check mark when one is, so the user also sees what
         ;; is in order.
         ;; A tool counts only for the firewall it sets up (John, 2026-11-30):
         ;; one for the other is left from before.
         (let* ((have (lambda (name) (pair? (keep (lambda (e) (and (equal? (field (cdr e) 'id) name)
                                                                     (= (field (cdr e) 'installed) 1)))
                                                  programs))))
                (fits (lambda (e) (let ((prog (tool-program (field (cdr e) 'id))))
                                    (or (not prog) (have prog)))))
                (fitting (keep fits tools))
                (left (keep (lambda (e) (not (fits e))) tools)))
           (if (pair? switchable)
               (append
                (list (section (G_ "A Program for the Firewall")
                               (G_ "A program that shows what may come in, and changes it without commands."))
                      (if (null? fitting)
                          (apply row 'advice (msg (G_ "No program to see and change the firewall"))
                                 (msg (G_ "None is installed, so its rules can only be changed with commands"))
                                 (if end-entry (list (fix 'gui (car end-entry))) '()))
                          (row 'ok (msg (G_ "A program to see and change the firewall is installed"))
                               (msg (G_ "{tool}: the rules can be changed without commands")
                                    (list 'tool (tool-name (field (cdr (car fitting)) 'id)))))))
                (map (lambda (e)
                       (row 'advice (msg (G_ "{tool} is installed, but {program} is not")
                                         (list 'tool (tool-name (field (cdr e) 'id)))
                                         (list 'program (list 'text (tool-program (field (cdr e) 'id)))))
                            (msg (G_ "It sets up that firewall only, so it is most likely left from before, and can be removed"))))
                     left))
               '()))
         ;; Services there is reason to believe the user lets in (John,
         ;; 2026-11-29: moved here from the Set Up page in the sidebar): facts,
         ;; each leading to its page, which lets it in from the local network.
         (if (and ufw (= (field (cdr ufw) 'installed) 1) (pair? services))
             (cons (section (G_ "Services to Let In")
                            (G_ "Installed and switched on here, and used from other computers on the local network. ufw turns them away unless a rule lets them in; each page lets one in from the local network only.")
                            (list 'info))
                   (map (lambda (e)
                          (row 'ok (list 'text (service-name (field (cdr e) 'id)))
                               (msg (G_ "Can be let in from the local network"))
                               (fix 'service (car e))))
                        services))
             '())
         ;; Facts only: a firewall decides whether they can be reached.
         (list (section (G_ "Network Services")
                        (G_ "Programs that wait for connections from other computers. A firewall decides whether they can be reached.")
                        (list 'info)))
         (list (listening-row l))
         (if (eq? verdict 'ok)
             (list (list 'note (msg (G_ "This shows that a firewall is active, not that its rules suit you. Which ports the rules let in is not checked."))))
             '())
         (if (and fw hidden (> (field fw 'legacy) 0))
             (list (list 'note (msg (G_ "This system also uses the older iptables, whose rules the program cannot read yet."))))
             '())
         (if (and fw hidden (> (field fw 'unread) 0))
             (list (list 'note (msg (G_ "There are more firewall chains than the program can judge, so some were not looked at."))))
             '())
         (if (not fw)
             (list (list 'note (msg (G_ "This report shows how the firewall programs are set up, not the rules the computer is using. Reading the rules needs the administrator password: from the Normal level, the report does it."))))
             '())))))
