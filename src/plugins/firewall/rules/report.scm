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

(define (home verdict title subtitle)
  (list 'home (list 'verdict verdict) (list 'title title) (list 'subtitle subtitle)))

(define (fix id n) (list 'fix id (list 'item n)))

;; --- The programs ----------------------------------------------------------

(define (program-name p)
  (let ((id (field p 'id)))
    (cond ((equal? id "ufw") (list 'text "ufw"))
          ((equal? id "firewalld") (list 'text "firewalld"))
          (else (msg (G_ "nftables, set up by hand"))))))

(define (switchable? p)
  (not (equal? (field p 'id) "nftables")))

;; A program's row. Once the rules are read, they are the answer, and a
;; program switched off is only how it is set up; before that, a program
;; switched off is the finding.
(define (program-row entry rules-known used)
  (let* ((n (car entry)) (p (cdr entry)) (on (field p 'on)))
    (cond ((and (= on 1) (= (field p 'ipv6) 0) used)
           ;; ufw's own setting leaves IPv6 out; the rules, when read, say
           ;; it again in their own row.
           (if rules-known
               (row 'ok (program-name p) (msg (G_ "Switched on at start-up, for IPv4 only")))
               (row 'warning (program-name p) (msg (G_ "Switched on at start-up, but its own setting leaves IPv6 out"))
                    (fix 'ipv6 n))))
          ((= on 1)
           (row 'ok (program-name p)
                (if (switchable? p)
                    (msg (G_ "Switched on at start-up"))
                    (msg (G_ "Its rules are loaded at start-up, from /etc/nftables.conf")))))
          ((= on 2)
           (row 'unknown (program-name p) (msg (G_ "Its settings could not be read"))))
          (rules-known
           (row 'ok (program-name p) (msg (G_ "Installed, switched off"))))
          (else
           (row 'warning (program-name p) (msg (G_ "Installed, but switched off"))
                (fix 'enable n))))))

;; --- The rules -------------------------------------------------------------

(define (family-row label covered used enable hidden)
  (cond (covered
         (row 'ok label (msg (G_ "Incoming connections are turned away unless a rule allows them"))))
        ((not used)
         (row 'ok label (msg (G_ "This computer has no IPv6 address besides loopback, so nothing reaches it this way"))))
        (hidden
         (row 'unknown label (msg (G_ "Not filtered by the rules the program can read"))))
        (else
         (apply row 'warning label (msg (G_ "Incoming connections are not filtered")) enable))))

(define (listening-text l)
  (cond ((not l) (msg (G_ "Which services listen could not be found out")))
        ((= (field l 'status) 1) (msg (G_ "Which services listen could not be found out")))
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
         (l-entry (first-with 'fw-listening entries))
         (l (and l-entry (cdr l-entry)))
         (fw-entry (first-with 'firewall entries))
         (fw (and fw-entry (cdr fw-entry)))
         (used (and end (= (field end 'ipv6-used) 1)))
         (on (keep (lambda (e) (= (field (cdr e) 'on) 1)) programs))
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
         (n-listening (if (and l (= (field l 'status) 0)) (field l 'services) 0))
         ;; The IPv6 fix: ufw's own setting, when that is what is off.
         (ipv6-fix (if (and ufw (= (field (cdr ufw) 'ipv6) 0) (= (field (cdr ufw) 'on) 1))
                       (list (fix 'ipv6 (car ufw)))
                       '()))
         (verdict
          (cond ((not end) 'unknown)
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
          (cond ((not end) (msg (G_ "The firewall could not be looked at")))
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
                ((not (null? switchable))
                 (msg (G_ "{program} is installed, but switched off")
                      (list 'program (program-name (cdr (car switchable))))))
                (else (msg (G_ "No firewall program found")))))
         (exposed
          (if (> n-listening 0)
              (msgn (N_ "{n} service listens for connections from the network, and other computers can reach it"
                        "{n} services listen for connections from the network, and other computers can reach them")
                    n-listening (list 'n n-listening))
              (msg (G_ "Nothing listens from the network right now; a firewall also protects against services started later")))))
    (if (not end)
        (list (list 'report (list 'verdict 'unknown) (list 'title title)
                    (list 'description (msg (G_ "Nothing is known about the firewall.")))))
        (append
         (list (list 'report (list 'verdict verdict) (list 'title title)
                     (list 'description
                           (msg (G_ "A firewall decides which connections from other computers may reach this one. Having one installed is not enough: it also has to be switched on.")))))
         ;; Home: one row, what fails, or that it is fine.
         (list (home verdict title
                     (cond ((eq? verdict 'warning) exposed)
                           ((and (not fw) (eq? verdict 'ok))
                            (msg (G_ "How it is set up; its rules are checked at the Normal level")))
                           ((and (not fw) (eq? verdict 'unknown) (not (null? on)) (null? unreadable))
                            (msg (G_ "Whether its rules filter is checked at the Normal level")))
                           ((and fw hidden (> (field fw 'legacy) 0))
                            (msg (G_ "The older iptables is in use, whose rules the program cannot read yet")))
                           ((and fw hidden)
                            (msg (G_ "There are more firewall chains than the program can judge")))
                           ((eq? verdict 'unknown) (msg (G_ "Nothing more is known")))
                           (else (msg (G_ "Nothing needs attention"))))))
         ;; The firewall in use without a program to see and change it
         ;; (John, 2026-11-22): on Home too, as a recommendation; with one,
         ;; a check mark, so the user also sees what is in order.
         (cond ((and (pair? on-switchable) (null? tools))
                (list (home 'advice (msg (G_ "No program to see and change the firewall"))
                            (msg (G_ "Its rules can only be changed with commands")))))
               ((and (pair? on-switchable) (pair? tools))
                (list (home 'ok (msg (G_ "A program to see and change the firewall is installed"))
                            (msg (G_ "{tool}: the rules can be changed without commands")
                                 (list 'tool (tool-name (field (cdr (car tools)) 'id)))))))
               (else '()))
         (if fw
             (list (list 'section (list 'title (msg (G_ "Incoming Traffic")))
                         (list 'description (msg (G_ "The rules the computer is using right now, whichever program set them up. IPv4 and IPv6 are the two ways other computers reach this one, and each needs its own filtering."))))
                   (family-row (msg (G_ "IPv4")) v4 #t (if v6 '() enable) hidden)
                   (family-row (msg (G_ "IPv6")) v6 used (if v4 ipv6-fix enable) hidden))
             '())
         (list (list 'section (list 'title (msg (G_ "Firewall Programs")))
                     (list 'description (msg (G_ "The programs that set up the firewall, and whether their own settings switch them on.")))))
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
         ;; A graphical program to see and change the rules (John,
         ;; 2026-11-21): a recommendation, never on Home and never worse
         ;; for the verdict, while ufw or firewalld is there and none is.
         (if (and (pair? switchable) (null? tools) end-entry)
             (list (row 'advice (msg (G_ "A program to see and change the firewall"))
                        (msg (G_ "None is installed, so its rules can only be changed with commands"))
                        (fix 'gui (car end-entry))))
             '())
         (list (list 'section (list 'title (msg (G_ "Network Services")))
                     (list 'description (msg (G_ "Programs that wait for connections from other computers. A firewall decides whether they can be reached.")))))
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
             (list (list 'note (msg (G_ "This report shows how the firewall programs are set up, not the rules the computer is using. Reading the rules needs the administrator password: the full report does it, and Home at the Normal level."))))
             '())))))
