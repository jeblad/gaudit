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
;; The same principles as Flatpak: only facts read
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

;; The wiki page of the problem each group is about, by the group's title:
;; one page per kind of problem, shared by the plugins that have it.
(define wiki-pages
  (list (cons "Kept Up to Date" "Automatic-Updates")
        (cons "Snaps in a Sandbox" "What-a-Sandbox-Lets-Through")
        (cons "Snaps With Wide Access" "What-a-Sandbox-Lets-Through")
        (cons "Snaps Without Updates" "Software-That-Lost-Its-Source-of-Updates")
        (cons "Runtimes Without Updates" "Software-That-Lost-Its-Source-of-Updates")
        (cons "Left Behind" "Left-Behind")
        (cons "Checking Snap" "Software-That-Is-Missing")))

(define (section title description . extra)
  ;; extra: (summary MSG), Home's subtitle while all in it is fine, or #f.
  (append (list 'section (list 'title (msg title)) (list 'description (msg description)))
          (let ((page (assoc title wiki-pages)))
            (if page (list (list 'more (cdr page))) '()))
          (keep (lambda (x) x) extra)))

(define day (* 24 60 60))

;; Not refreshed for longer than this is a warning (as Home's probe had it).
(define refresh-max-age (* 7 day))

(define (ago seconds)
  (let ((days (quotient seconds day)))
    (if (< days 1)
        (msg (G_ "less than a day ago"))
        (msgn (N_ "{n} day ago" "{n} days ago") days (list 'n days)))))

;; snapd refreshes the snaps by itself (moved here from
;; Home's own Snap row); one snap held, its own row says.
(define (refresh-rows rf)
  (let ((known (and rf (on? rf 'known))) (age (if rf (field rf 'age) 0))
        (hold (if rf (field rf 'hold) 0)))
    (list (cond ((not rf)
                 (row 'unknown (msg (G_ "When the snaps were last refreshed is not known"))
                      (msg (G_ "snapd did not say"))))
                ((and known (> age refresh-max-age))
                 (row 'warning (msg (G_ "The snaps were last refreshed {when}") (list 'when (ago age)))
                      (msg (G_ "snapd refreshes them by itself, but has not done so for a week"))))
                (known
                 (row 'ok (msg (G_ "snapd refreshes the snaps by itself"))
                      (msg (G_ "Last {when}") (list 'when (ago age)))))
                (else
                 (row 'ok (msg (G_ "snapd refreshes the snaps by itself"))
                      (msg (G_ "It has not said when it last did")))))
          (and (> hold 0)
               (row 'warning (msg (G_ "Refreshes are held for every snap"))
                    (msgn (N_ "For {n} more day · until then, no snap gets fixes"
                              "For {n} more days · until then, no snap gets fixes")
                          (max 1 (quotient hold day)) (list 'n (max 1 (quotient hold day)))))))))

(define (refresh-summary rf)
  (and rf (on? rf 'known) (<= (field rf 'age) refresh-max-age) (= (field rf 'hold) 0)
       (list 'summary (msg (G_ "Updated automatically by snapd, last {when}")
                           (list 'when (ago (field rf 'age)))))))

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
(define (minor? a cs) (or (wide? cs) (= (field a 'held) 1)))

;; Each fact twice: to start a subtitle (a capital) and to follow " · ".
(define (facts a cs)
  (let ((out (unique (map (lambda (c) (field c 'interface)) (keep conn-escape? cs))))
        (wide (unique (map (lambda (c) (field c 'interface)) (keep conn-wide? cs))))
        (manual (unique (map (lambda (c) (field c 'interface)) (keep (lambda (c) (on? c 'manual)) cs)))))
    (append
     (cond ((equal? (field a 'confinement) "classic")
            (list (msg (G_ "has no sandbox (classic)"))))
           ((equal? (field a 'confinement) "devmode")
            (list (msg (G_ "its sandbox only logs (developer mode)"))))
           (else '()))
     (if (pair? out)
         (list (msg (G_ "may leave its sandbox: {ifaces}") (list 'ifaces (join-names out))))
         '())
     (if (pair? wide)
         (list (msg (G_ "wide access: {ifaces}") (list 'ifaces (join-names wide))))
         '())
     (if (pair? manual)
         (list (msg (G_ "connected by hand: {ifaces}") (list 'ifaces (join-names manual))))
         '())
     (if (on? a 'local)
         (list (msg (G_ "installed from a file: never updated, not signed by the store")))
         '())
     (cond ((forever? a)
            (list (msg (G_ "held from updates indefinitely"))))
           ((= (field a 'held) 1)
            (list (msg (G_ "held from updates for now"))))
           (else '()))
     (if (> (field a 'inhibit) 0)
         (list (msg (G_ "an update waits until it is closed")))
         '())
     (cond ((= (field a 'verified) 0)
            (list (msg (G_ "its publisher is not verified by the store"))))
           ((and (= (field a 'verified) 2) (wide? cs))
            (list (msg (G_ "not known whether the store has verified its publisher"))))
           (else '())))))

;; The snaps that stay within their sandbox, as one row: how many, and at
;; most three named, then how many more.
(define (within-row within)
  (let* ((n (length within))
         (names (map (lambda (e) (list 'text (field (cdr e) 'title))) within))
         (named (let take ((l names) (k 3)) (if (or (null? l) (= k 0)) '() (cons (car l) (take (cdr l) (- k 1))))))
         (rest (- n (length named))))
    (row 'ok
         (msgn (N_ "{n} snap stays within its sandbox" "{n} snaps stay within their sandbox") n (list 'n n))
         (cons 'join (append named
                             (if (> rest 0)
                                 (list (msgn (N_ "and {n} more" "and {n} more") rest (list 'n rest)))
                                 '()))))))

;; A fragment is kept once, in lower case; the one that comes first gets its
;; capital from the GUI, after the translation (an `upcase` message).
(define (cap m) (list 'upcase m))

(define (join-msgs parts)
  (cond ((null? parts) (msg (G_ "Stays within its sandbox")))
        ((null? (cdr parts)) (cap (car parts)))
        (else (cons 'join (cons (cap (car parts)) (cdr parts))))))

(define (app-row entry conns)
  (let* ((n (car entry)) (a (cdr entry)) (cs (conns-of a conns))
         (verdict (cond ((serious? a cs) 'warning) ((minor? a cs) 'advice) (else 'ok)))
         (fix (cond ((pair? cs) 'reach)
                    ((no-sandbox? a) 'classic)
                    ((on? a 'local) 'local)
                    ((> (field a 'held) 0) 'held)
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

;; The same on every report, an empty one too; why it is empty is its lead.
(define what-it-does
  (msg (G_ "The program reads what each snap may reach, from the [[interfaces|Glossary#interface]] snapd has connected, and whether the snaps are kept up to date. It says nothing about how well a snap is made.")))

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
         (serious (keep (lambda (e) (serious? (cdr e) (cs-of e))) apps)))
    (cond
     ((equal? status "none")
      ;; Nothing to say: no group on Home either.
      (list (list 'report (list 'verdict 'ok) (list 'title (msg (G_ "Snap is not installed")))
                  (list 'description what-it-does)
                  (list 'lead (msg (G_ "There are no snaps on this computer.")))
                  (list 'applies 0))))
     ((not (equal? status "ok"))
      (append
       (list (list 'report (list 'verdict (if (equal? status "not-running") 'warning 'unknown))
                   (list 'title (if (equal? status "not-running")
                                    (msg (G_ "snapd does not answer"))
                                    (msg (G_ "The snaps could not be checked"))))
                   (list 'description what-it-does)
                   (list 'lead
                         (cond ((equal? status "not-running")
                                (msg (G_ "snapd, which runs and updates the snaps, does not answer.")))
                               ((equal? status "missing-library")
                                (msg (G_ "A library the program reads snapd with, json-glib, is not installed.")))
                               (else (msg (G_ "Nothing is known about the snaps.")))))))
       (cond ((equal? status "not-running")
              (list (section (G_ "Kept Up to Date") (G_ "Whether snapd refreshes the snaps by itself."))
                    (row 'warning (msg (G_ "snapd does not answer"))
                         (msg (G_ "Nothing keeps the snaps up to date while it does not run")))))
             ((equal? status "missing-library")
              (list (section (G_ "Checking Snap") (G_ "What the program needs to look at the snaps."))
                    (row 'unknown (msg (G_ "Software needed to check snaps is missing"))
                         (msg (G_ "json-glib, the library the program reads snapd with"))
                         (list 'fix 'library (list 'item 0)))))
             (else '()))))
     (else
      (let* ((rf (first-with 'sn-refresh entries))
             (refresh (keep (lambda (r) r) (refresh-rows rf)))
             (stale (pair? (keep (lambda (r) (eq? (cadr (cadr r)) 'warning)) refresh)))
             ;; Each snap in one group only, the heaviest it has; its row says all of it.
             (leaves (keep (lambda (e) (escapes? (cdr e) (cs-of e))) apps))
             (no-updates (keep (lambda (e) (and (not (memq e leaves))
                                                (or (on? (cdr e) 'local) (> (field (cdr e) 'held) 0))))
                               apps))
             (wide (keep (lambda (e) (and (not (memq e leaves)) (not (memq e no-updates)) (wide? (cs-of e))))
                         apps))
             (within (keep (lambda (e) (and (not (memq e leaves)) (not (memq e no-updates))
                                            (not (memq e wide))))
                           apps))
             (group (lambda (title description entries . extra)
                      (if (null? entries)
                          '()
                          (cons (apply section title description extra)
                                (map (lambda (e) (app-row e conns)) entries)))))
             ;; Those that may leave their sandbox a row each, with their fix;
             ;; those that stay within it one row together, which hides
             ;; nothing that is not in order. The chevron in the header
             ;; leads to a page with all of them.
             (sandbox
              (if (and (null? leaves) (null? within))
                  '()
                  (cons (section (G_ "Snaps in a Sandbox")
                                 (G_ "Snaps that may leave their [[sandbox|Glossary#sandbox]] one by one, and those that stay within it counted together.")
                                 (list 'summary (msgn (N_ "{n} snap stays within its sandbox"
                                                          "{n} snaps stay within their sandbox")
                                                      (length within) (list 'n (length within))))
                                 (list 'fix 'sandbox-all (list 'item (car (car apps)))))
                        (append (map (lambda (e) (app-row e conns)) leaves)
                                (if (null? within) '() (list (within-row within))))))))
        (append
         (list (list 'report
                     (list 'verdict (if (or (pair? serious) stale) 'warning 'ok))
                     (list 'title (cond ((pair? serious)
                                         (msgn (N_ "{n} snap needs attention" "{n} snaps need attention")
                                               (length serious) (list 'n (length serious))))
                                        (stale (msg (G_ "The snaps are not kept up to date")))
                                        (else (msg (G_ "No snap reaches far beyond its sandbox")))))
                     (list 'description what-it-does)
                     (list 'lead (msg (G_ "What keeps the snaps up to date comes first. Then each snap is listed once, under the most serious thing found about it.")))))
       (list (list 'note (msg (G_ "Snaps run in a [[sandbox|Glossary#sandbox]], so a flaw in a snap reaches only what the sandbox lets through. That holds only while the [[interfaces|Glossary#interface]] stay narrow and snapd keeps the snaps updated.")) (list 'more "Snap")))
         ;; One group per question, each one row on Home.
         (cons (section (G_ "Kept Up to Date") (G_ "Whether snapd refreshes the snaps by itself.")
                        (refresh-summary rf))
               refresh)
         (if (null? apps)
             (list (section (G_ "Snaps") (G_ "Each snap, and what it may reach beyond its [[sandbox|Glossary#sandbox]]."))
                   (row 'ok (msg (G_ "No snaps with programs are installed")) (msg (G_ "Only the system's own, if anything"))))
             '())
         sandbox
         (group (G_ "Snaps Without Updates")
                (G_ "Installed from a file, so never refreshed, or held from updates.")
                no-updates)
         (group (G_ "Snaps With Wide Access")
                (G_ "[[Interfaces|Glossary#interface]] that reach your files, keys, camera, microphone or the network's settings. A warning when the store has not [[verified|Glossary#verified]] who publishes the snap.")
                wide)
         (if (pair? left)
             (append
              (list (section (G_ "Left Behind")
                             (G_ "Not snaps you use, but parts that came along when a snap was installed, and that no installed snap needs now.")))
              (map left-row left))
             '())
         (if (and end (= (field end 'more) 1))
             (list (list 'note (msg (G_ "There were more than can be listed; the first are shown."))))
             '())
         (list (list 'note (msg (G_ "What a snap may reach is what snapd has connected for it. Whether it uses that is not seen from here."))))))))))
