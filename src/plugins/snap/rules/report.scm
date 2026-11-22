;; SPDX-License-Identifier: GPL-3.0-only
;; Snap: the report on the collection ("gaudit-orchestrator snap quick").
;;
;; Evaluated by gaudit-engine in (ice-9 sandbox): pure bindings only, no I/O.
;; The input is data, never code:
;;
;;   (input (system ...) (level "...")
;;          (collection (sn-state (status "ok"|"none"|"not-running"|"missing-library"|"not-built"|"error"))
;;                      (sn-app (name "...") (title "...") (type "...") (publisher "...") (verified 0|1|2)
;;                              (confinement "strict"|"classic"|"devmode") (local 0|1) (held 0|1|2)
;;                              (base "...") (inhibit N)) ...
;;                      (sn-conn (snap "...") (plug "...") (interface "...") (manual 0|1) (write 0|1)) ...
;;                      (sn-left (name "...") (kind "base"|"content")) ...
;;                      (sn-end (snaps N) (more 0|1))))
;;
;; The same principles as Flatpak (John, 2026-11-22): only facts read
;; locally, said as who can reach what, never how well a snap is made. No
;; sandbox (classic, a clear flag that something is not as it should be,
;; whatever the reason), developer mode, an interface out of the sandbox,
;; a snap installed from a file (never updated, not signed by the store)
;; or held from updates without end is a warning; wide access is a warning
;; when the store has not verified the publisher, or that is not known, and
;; a recommendation when it has, since someone other than the developer is
;; then one more who can change what runs. The interfaces' kinds are the
;; collector's (snap-ifaces.h), repeated here for the rule. Texts are
;; English msgids in the plugin's own text domain (G_, and N_ for a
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

(define (first-with head entries)
  (cond ((null? entries) #f)
        ((eq? (car (cdar entries)) head) (cdar entries))
        (else (first-with head (cdr entries)))))

(define (msg text . args) (cons 'msg (cons text args)))
(define (msgn forms n . args) (cons 'msgn (append forms (cons n args))))

(define (row verdict title subtitle . more)
  (append (list 'row (list 'verdict verdict) (list 'title title) (list 'subtitle subtitle)) more))

(define (home verdict title subtitle)
  (list 'home (list 'verdict verdict) (list 'title title) (list 'subtitle subtitle)))

(define (on? a key) (= (field a key) 1))

(define escape-ifaces
  '("snapd-control" "docker-support" "lxd-support" "multipass-support" "kubernetes-support"
    "greengrass-support" "kernel-module-control" "kernel-module-load" "mount-control"
    "block-devices" "raw-volume" "physical-memory-control" "io-ports-control" "desktop-launch"))

(define (conn-escape? c)
  (let ((iface (field c 'interface)))
    (if (or (equal? iface "personal-files") (equal? iface "system-files"))
        (on? c 'write)
        (and (member iface escape-ifaces) #t))))

;; Every connection the collector sends is escape or wide.
(define (conn-wide? c) (not (conn-escape? c)))

(define (join-names names)
  (cond ((null? names) "")
        ((null? (cdr names)) (car names))
        (else (string-append (car names) ", " (join-names (cdr names))))))

(define (unique names)
  (let loop ((names names) (acc '()))
    (cond ((null? names) (reverse acc))
          ((member (car names) acc) (loop (cdr names) acc))
          (else (loop (cdr names) (cons (car names) acc))))))

(define (conns-of a conns)
  (keep (lambda (c) (equal? (field c 'snap) (field a 'name))) conns))

(define (no-sandbox? a) (not (equal? (field a 'confinement) "strict")))
(define (escapes? a cs) (or (no-sandbox? a) (pair? (keep conn-escape? cs))))
(define (wide? cs) (pair? (keep conn-wide? cs)))
(define (verified? a) (= (field a 'verified) 1))
(define (forever? a) (= (field a 'held) 2))
(define (serious? a cs)
  (or (escapes? a cs) (on? a 'local) (forever? a) (and (wide? cs) (not (verified? a)))))
(define (minor? a cs) (wide? cs))

;; Each fact twice: to start a subtitle (a capital) and to follow " · ".
(define (facts a cs)
  (let ((out (unique (map (lambda (c) (field c 'interface)) (keep conn-escape? cs))))
        (wide (unique (map (lambda (c) (field c 'interface)) (keep conn-wide? cs))))
        (manual (unique (map (lambda (c) (field c 'interface)) (keep (lambda (c) (on? c 'manual)) cs)))))
    (append
     (cond ((equal? (field a 'confinement) "classic")
            (list (cons (msg (G_ "Has no sandbox (classic)")) (msg (G_ "has no sandbox (classic)")))))
           ((equal? (field a 'confinement) "devmode")
            (list (cons (msg (G_ "Its sandbox only logs (developer mode)"))
                        (msg (G_ "its sandbox only logs (developer mode)")))))
           (else '()))
     (if (pair? out)
         (list (cons (msg (G_ "May leave its sandbox: {ifaces}") (list 'ifaces (join-names out)))
                     (msg (G_ "may leave its sandbox: {ifaces}") (list 'ifaces (join-names out)))))
         '())
     (if (pair? wide)
         (list (cons (msg (G_ "Wide access: {ifaces}") (list 'ifaces (join-names wide)))
                     (msg (G_ "wide access: {ifaces}") (list 'ifaces (join-names wide)))))
         '())
     (if (pair? manual)
         (list (cons (msg (G_ "Connected by hand: {ifaces}") (list 'ifaces (join-names manual)))
                     (msg (G_ "connected by hand: {ifaces}") (list 'ifaces (join-names manual)))))
         '())
     (if (on? a 'local)
         (list (cons (msg (G_ "Installed from a file: never updated, not signed by the store"))
                     (msg (G_ "installed from a file: never updated, not signed by the store"))))
         '())
     (if (forever? a)
         (list (cons (msg (G_ "Held from updates without end")) (msg (G_ "held from updates without end"))))
         '())
     (if (> (field a 'inhibit) 0)
         (list (cons (msg (G_ "An update waits until it is closed")) (msg (G_ "an update waits until it is closed"))))
         '())
     (cond ((= (field a 'verified) 0)
            (list (cons (msg (G_ "Its publisher is not verified by the store"))
                        (msg (G_ "its publisher is not verified by the store")))))
           ((and (= (field a 'verified) 2) (wide? cs))
            (list (cons (msg (G_ "Not known whether the store has verified its publisher"))
                        (msg (G_ "not known whether the store has verified its publisher")))))
           (else '())))))

(define (join-rest parts)
  (if (null? (cdr parts))
      (cdr (car parts))
      (msg (G_ "{a} · {b}") (list 'a (cdr (car parts))) (list 'b (join-rest (cdr parts))))))

(define (join-msgs parts)
  (cond ((null? parts) (msg (G_ "Stays within its sandbox")))
        ((null? (cdr parts)) (car (car parts)))
        (else (msg (G_ "{a} · {b}") (list 'a (car (car parts))) (list 'b (join-rest (cdr parts)))))))

(define (app-row entry conns)
  (let* ((n (car entry)) (a (cdr entry)) (cs (conns-of a conns))
         (verdict (cond ((serious? a cs) 'warning) ((minor? a cs) 'advice) (else 'ok)))
         (fix (cond ((pair? cs) 'reach)
                    ((no-sandbox? a) 'classic)
                    ((on? a 'local) 'local)
                    ((forever? a) 'held)
                    (else #f))))
    (apply row verdict (list 'text (field a 'title)) (join-msgs (facts a cs))
           (if fix (list (list 'fix fix (list 'item n))) '()))))

(define (left-row entry)
  (let ((n (car entry)) (l (cdr entry)))
    (row 'advice (list 'text (field l 'name))
         (if (equal? (field l 'kind) "base")
             (msg (G_ "A base no installed snap uses"))
             (msg (G_ "Shared content no installed snap uses")))
         (list 'fix 'left (list 'item n)))))

(define (report input)
  (let* ((entries (numbered (section-of input 'collection)))
         (state (first-with 'sn-state entries))
         (status (if state (field state 'status) "error"))
         (end (first-with 'sn-end entries))
         (conns (map cdr (keep (lambda (e) (eq? (car (cdr e)) 'sn-conn)) entries)))
         (apps (keep (lambda (e) (and (eq? (car (cdr e)) 'sn-app) (equal? (field (cdr e) 'type) "app")))
                     entries))
         (left (keep (lambda (e) (eq? (car (cdr e)) 'sn-left)) entries))
         (cs-of (lambda (e) (conns-of (cdr e) conns)))
         (serious (keep (lambda (e) (serious? (cdr e) (cs-of e))) apps))
         ;; Each snap counted once, in the heaviest it has.
         (escapes (keep (lambda (e) (escapes? (cdr e) (cs-of e))) serious))
         (wides (keep (lambda (e) (and (not (escapes? (cdr e) (cs-of e))) (wide? (cs-of e))
                                       (not (verified? (cdr e)))))
                      serious))
         (locals (keep (lambda (e) (and (on? (cdr e) 'local) (not (escapes? (cdr e) (cs-of e)))
                                        (not (member e wides))))
                       serious))
         (helds (keep (lambda (e) (and (forever? (cdr e)) (not (member e escapes)) (not (member e wides))
                                       (not (member e locals))))
                      serious)))
    (cond
     ((equal? status "none")
      (list (list 'report (list 'verdict 'ok) (list 'title (msg (G_ "Snap is not installed")))
                  (list 'description (msg (G_ "There are no snaps on this computer."))))))
     ((not (equal? status "ok"))
      (list (list 'report (list 'verdict 'unknown) (list 'title (msg (G_ "The snaps could not be looked at")))
                  (list 'description
                        (cond ((equal? status "not-running")
                               (msg (G_ "snapd, which runs and updates the snaps, does not answer.")))
                              ((equal? status "missing-library")
                               (msg (G_ "A library the program reads snapd with, json-glib, is not installed.")))
                              (else (msg (G_ "Nothing is known about the snaps."))))))))
     (else
      (append
       (list (list 'report
                   (list 'verdict (if (pair? serious) 'warning 'ok))
                   (list 'title (if (pair? serious)
                                    (msgn (N_ "{n} snap needs attention" "{n} snaps need attention")
                                          (length serious) (list 'n (length serious)))
                                    (msg (G_ "No snap reaches far beyond its sandbox"))))
                   (list 'description (msg (G_ "What each installed snap may reach, from the interfaces snapd has connected. It says nothing about how well a snap is made.")))))
       (if (null? serious)
           (list (home 'ok (msg (G_ "No snap reaches far beyond its sandbox"))
                       (msg (G_ "Nothing needs attention"))))
           (append
            (if (pair? escapes)
                (list (home 'warning
                            (msgn (N_ "{n} snap may leave its sandbox" "{n} snaps may leave their sandbox")
                                  (length escapes) (list 'n (length escapes)))
                            (msg (G_ "No sandbox, developer mode, or an interface out of it"))))
                '())
            (if (pair? wides)
                (list (home 'warning
                            (msgn (N_ "{n} snap has wide access" "{n} snaps have wide access")
                                  (length wides) (list 'n (length wides)))
                            (msgn (N_ "The store has not verified who publishes it"
                                      "The store has not verified who publishes them")
                                  (length wides) (list 'n (length wides)))))
                '())
            (if (pair? locals)
                (list (home 'warning
                            (msgn (N_ "{n} snap is installed from a file" "{n} snaps are installed from a file")
                                  (length locals) (list 'n (length locals)))
                            (msgn (N_ "It is never updated" "They are never updated")
                                  (length locals) (list 'n (length locals)))))
                '())
            (if (pair? helds)
                (list (home 'warning
                            (msgn (N_ "{n} snap is held from updates without end"
                                      "{n} snaps are held from updates without end")
                                  (length helds) (list 'n (length helds)))
                            (msg (G_ "Until it is let go, it gets no fixes"))))
                '())))
       (list (list 'section (list 'title (msg (G_ "Snaps")))
                   (list 'description (msg (G_ "Each snap, and what it may reach beyond its sandbox.")))))
       (if (null? apps)
           (list (row 'ok (msg (G_ "No snaps with programs are installed")) (msg (G_ "Only the system's own, if anything"))))
           (map (lambda (e) (app-row e conns)) apps))
       (if (pair? left)
           (append
            (list (list 'section (list 'title (msg (G_ "Left Behind")))
                        (list 'description (msg (G_ "Not snaps you use, but parts that came along when a snap was installed, and that no installed snap needs now.")))))
            (map left-row left))
           '())
       (if (and end (= (field end 'more) 1))
           (list (list 'note (msg (G_ "There were more than can be listed; the first are shown."))))
           '())
       (list (list 'note (msg (G_ "What a snap may reach is what snapd has connected for it. Whether it uses that is not seen from here.")))))))))
