;; SPDX-License-Identifier: GPL-3.0-only
;; Flatpak: the report on the collection ("gaudit-orchestrator flatpak quick").
;;
;; Evaluated by gaudit-engine in (ice-9 sandbox): pure bindings only, no I/O.
;; The input is data, never code:
;;
;;   (input (system ...) (level "...")
;;          (collection (fp-state (status "ok"|"none"|"missing-library"|"not-built"|"error"))
;;                      (fp-app (id "...") (name "...") (where "system"|"user") (eol 0|1)
;;                              (home 0|1|2) (host 0|1|2) (x11 0|1) (devall 0|1) (bus 0|1)
;;                              (escape 0|1) (extra 0|1) (verified 0|1|2) (deployed N) (offered 0|1|2)) ...
;;                      (fp-end (apps N) (eol-apps N) (eol-unused N) (eol-pinned N) (more 0|1))))
;;
;; Only facts that can be read locally, said as who can reach what (John,
;; 2026-11-21): never how well an app is made, or whether its developers
;; are still at it. A way out of the sandbox, the whole computer or an
;; end-of-life runtime is a warning; the whole home folder, X11 without
;; Wayland, every device, extra data or a publisher Flathub has not
;; verified is a recommendation. Texts are English msgids in the plugin's
;; own text domain (G_, and N_ for a singular and plural pair).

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
;; home and host: 0 none, 1 to read, 2 to read and change (John, 2026-11-22).
(define (reads? a key) (> (field a key) 0))
(define (changes? a key) (= (field a key) 2))

;; The reaches that make it a warning, and those that make it a recommendation;
;; extra data and verification are facts on the row, nothing more.
;; A warning (John, 2026-11-22): a way out of the sandbox, the whole bus,
;; or files to change anywhere or in the whole home folder, where the files
;; that start programs at login are (~/.bashrc, ~/.config/autostart), so a
;; way out at the next login.
(define (serious? a) (or (on? a 'escape) (on? a 'bus) (changes? a 'host) (changes? a 'home)))
;; No longer offered by its source: it gets no updates (John, 2026-11-22).
(define (gone? a) (= (field a 'offered) 0))
(define (minor? a) (or (reads? a 'home) (reads? a 'host) (on? a 'x11) (on? a 'devall)))

;; Each fact twice: to start a subtitle (a capital) and to follow " · ".
(define (facts a)
  (append
   (if (on? a 'escape) (list (cons (msg (G_ "May leave its sandbox")) (msg (G_ "may leave its sandbox")))) '())
   (if (on? a 'bus) (list (cons (msg (G_ "May use the whole session or system bus"))
                                (msg (G_ "may use the whole session or system bus")))) '())
   (cond ((changes? a 'host) (list (cons (msg (G_ "May read and change every file you can"))
                                         (msg (G_ "may read and change every file you can")))))
         ((reads? a 'host) (list (cons (msg (G_ "May read every file you can")) (msg (G_ "may read every file you can")))))
         (else '()))
   (cond ((reads? a 'host) '())  ; the home folder is part of it
         ((changes? a 'home) (list (cons (msg (G_ "May read and change your whole home folder"))
                                         (msg (G_ "may read and change your whole home folder")))))
         ((reads? a 'home) (list (cons (msg (G_ "May read your whole home folder"))
                                       (msg (G_ "may read your whole home folder")))))
         (else '()))
   (if (on? a 'devall) (list (cons (msg (G_ "May use every device")) (msg (G_ "may use every device")))) '())
   (if (on? a 'x11) (list (cons (msg (G_ "Uses X11 without Wayland")) (msg (G_ "uses X11 without Wayland")))) '())
   (if (gone? a) (list (cons (msg (G_ "No longer offered by its source, so it gets no updates"))
                             (msg (G_ "no longer offered by its source, so it gets no updates")))) '())
   (if (on? a 'eol) (list (cons (msg (G_ "No longer gets security updates")) (msg (G_ "no longer gets security updates")))) '())
   (if (on? a 'extra) (list (cons (msg (G_ "Its program comes from the vendor")) (msg (G_ "its program comes from the vendor")))) '())
   (if (= (field a 'verified) 0) (list (cons (msg (G_ "Not verified by Flathub")) (msg (G_ "not verified by Flathub")))) '())))

(define (join-rest parts)
  (if (null? (cdr parts))
      (cdr (car parts))
      (msg (G_ "{a} · {b}") (list 'a (cdr (car parts))) (list 'b (join-rest (cdr parts))))))

(define (join-msgs parts)
  (cond ((null? parts) (msg (G_ "Stays within its sandbox")))
        ((null? (cdr parts)) (car (car parts)))
        (else (msg (G_ "{a} · {b}") (list 'a (car (car parts))) (list 'b (join-rest (cdr parts)))))))

(define (app-row entry)
  (let* ((n (car entry)) (a (cdr entry))
         (verdict (cond ((or (serious? a) (on? a 'eol) (gone? a)) 'warning)
                        ((minor? a) 'advice)
                        (else 'ok)))
         (fix (cond ((serious? a) 'reach)
                    ((gone? a) 'gone)
                    ((on? a 'eol) 'eol)
                    ((minor? a) 'reach)
                    (else #f))))
    (apply row verdict (list 'text (field a 'name)) (join-msgs (facts a))
           (if fix (list (list 'fix fix (list 'item n))) '()))))

(define (report input)
  (let* ((entries (numbered (section-of input 'collection)))
         (state (first-with 'fp-state entries))
         (status (if state (field state 'status) "error"))
         (end (first-with 'fp-end entries))
         (apps (keep (lambda (e) (eq? (car (cdr e)) 'fp-app)) entries))
         (serious (keep (lambda (e) (serious? (cdr e))) apps))
         (eol (keep (lambda (e) (or (on? (cdr e) 'eol) (gone? (cdr e)))) apps))
         (gone (keep (lambda (e) (gone? (cdr e))) apps)))
    (cond
     ((equal? status "none")
      (list (list 'report (list 'verdict 'ok) (list 'title (msg (G_ "Flatpak is not installed")))
                  (list 'description (msg (G_ "There are no Flatpak apps on this computer."))))))
     ((not (equal? status "ok"))
      (list (list 'report (list 'verdict 'unknown) (list 'title (msg (G_ "The Flatpak apps could not be looked at")))
                  (list 'description
                        (if (equal? status "missing-library")
                            (msg (G_ "The library the program reads Flatpak with, libflatpak0, is not installed."))
                            (msg (G_ "Nothing is known about the Flatpak apps.")))))))
     (else
      (append
       (list (list 'report
                   (list 'verdict (cond ((or (pair? serious) (pair? eol)) 'warning) (else 'ok)))
                   (list 'title (cond ((pair? serious)
                                       (msgn (N_ "{n} app may reach beyond its sandbox"
                                                 "{n} apps may reach beyond their sandbox")
                                             (length serious) (list 'n (length serious))))
                                      ((pair? eol)
                                       (msgn (N_ "{n} app no longer gets security updates"
                                                 "{n} apps no longer get security updates")
                                             (length eol) (list 'n (length eol))))
                                      (else (msg (G_ "No app reaches far beyond its sandbox")))))
                   (list 'description (msg (G_ "What each installed app may reach, from its own permissions and the overrides that change them. It says nothing about how well an app is made.")))))
       ;; Home: the reach, and apps no longer offered; end-of-life apps
       ;; have Home's own row.
       (if (pair? gone)
           (list (home 'warning
                       (msgn (N_ "{n} Flatpak app is no longer offered by its source"
                                 "{n} Flatpak apps are no longer offered by their source")
                             (length gone) (list 'n (length gone)))
                       (msgn (N_ "It gets no updates" "They get no updates") (length gone)
                             (list 'n (length gone)))))
           '())
       (list (if (pair? serious)
                 (home 'warning
                       (msgn (N_ "{n} Flatpak app may reach beyond its sandbox"
                                 "{n} Flatpak apps may reach beyond their sandbox")
                             (length serious) (list 'n (length serious)))
                       (msg (G_ "Out of the sandbox, the session bus, or files to change in the whole home folder or beyond")))
                 (home 'ok (msg (G_ "No Flatpak app reaches far beyond its sandbox"))
                       (msg (G_ "Nothing needs attention")))))
       (list (list 'section (list 'title (msg (G_ "Apps")))
                   (list 'description (msg (G_ "Each app, and what it may reach beyond its sandbox.")))))
       (if (null? apps)
           (list (row 'ok (msg (G_ "No apps are installed")) (msg (G_ "Only runtimes, if anything"))))
           (map app-row apps))
       (if (and end (= (field end 'more) 1))
           (list (list 'note (msg (G_ "There were more apps than can be listed; the first are shown."))))
           '())
       (if (pair? gone)
           (list (list 'note (msg (G_ "Whether an app is still offered is read from the list Flatpak kept the last time it looked for updates, never asked over the network."))))
           '())
       (list (list 'note (msg (G_ "What an app may reach is what it asked for, and what overrides add or take away. Whether it uses that is not seen from here.")))))))))
