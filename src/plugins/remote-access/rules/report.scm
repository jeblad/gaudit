;; SPDX-License-Identifier: GPL-3.0-only
;; Remote Access: the report on the collection ("gaudit-orchestrator remote").
;;
;; Evaluated by gaudit-engine in (ice-9 sandbox): pure bindings only, no I/O.
;; The input is data, never code:
;;
;;   (input (system (host "...") (distro "...") (backend "..."))
;;          (level "quick"|"full")
;;          (collection (ra-desktop (read 0|1) (rdp 0|1) (vnc 0|1) (control 0|1) (prompt 0|1)
;;                                  (networks N) (desktop-on 0|1) (login-on 0|1))
;;                      (ra-lock (id "remote-desktop"|"remote-login") (locked 0|1|2)) ...
;;                      (ra-end (desktop 0|1))))
;;
;; Services that let another computer see, control or log in to this one
;; (John, 2026-12-01), apart from Shared Folders, which is about files. This
;; program is for the computer in front of the user; a desktop seen or
;; controlled from elsewhere is said as who can reach what. Who can reach a
;; service is the firewall's; how whoever reaches it proves who they are is
;; this plugin's. A service switched on is a warning; one that can be
;; started but is not locked a recommendation to lock it until it is
;; needed. Texts are English msgids in the plugin's own text domain (G_,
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
        ((eq? (car (cdar entries)) head) (cdar entries))
        (else (first-with head (cdr entries)))))

(define (msg text . args) (cons 'msg (cons text args)))

(define (row verdict title subtitle . more)
  (append (list 'row (list 'verdict verdict) (list 'title title) (list 'subtitle subtitle)) more))

;; --- Locked until needed ---------------------------------------------------
;;
;; A service masked, so nothing starts it, not Settings nor a program over
;; D-Bus: recommended until there is a clear need for it.

(define (lock-of locks id)
  (let ((l (keep (lambda (e) (equal? (field (cdr e) 'id) id)) locks)))
    (if (null? l) #f (car l))))

(define (locked? lock) (and lock (> (field (cdr lock) 'locked) 0)))

(define (lock-fix lock) (if lock (list (list 'fix 'lock (list 'item (car lock)))) '()))

;; --- GNOME's remote desktop (John, 2026-11-21) ------------------------------
;;
;; Two things in one package. What each is, in plain words, first in every
;; subtitle: one shares the session already logged in to, the other makes
;; a new session for whoever logs in.

(define (with what rest) (msg (G_ "{what} · {rest}") (list 'what what) (list 'rest rest)))
(define locked-text (msg (G_ "locked, so nothing can start it until it is unlocked")))
(define not-locked-text (msg (G_ "not switched on, but it can be; locking it until you need it is recommended")))

(define (desktop-sharing? r lock)
  (and (= (field r 'read) 1) (or (= (field r 'rdp) 1) (= (field r 'vnc) 1))
       (or (= (field r 'desktop-on) 1) (> (field r 'networks) 0))
       (not (locked? lock))))

(define (login-on? r lock)
  (and (= (field r 'login-on) 1) (not (locked? lock))))

(define (desktop-row r dl)
  (let ((name (msg (G_ "Remote Desktop")))
        (what (msg (G_ "Shares the session you are already logged in to"))))
    (cond ((= (field r 'read) 0)
           (row 'unknown name (with what (msg (G_ "its settings could not be read")))))
          ((desktop-sharing? r dl)
           (apply row 'warning
                  (if (= (field r 'control) 1)
                      (msg (G_ "Another computer can see and control this desktop"))
                      (msg (G_ "Another computer can see this desktop")))
                  (with what
                        (if (and (= (field r 'vnc) 1) (= (field r 'prompt) 1) (= (field r 'rdp) 0))
                            (msg (G_ "as you, with everything you are logged in to; VNC asks you before each connection"))
                            (msg (G_ "as you, with everything you are logged in to"))))
                  (lock-fix dl)))
          ((and dl (= (field (cdr dl) 'locked) 2))
           (row 'ok (msg (G_ "{name} is locked by the administrator") (list 'name name)) what))
          ((locked? dl)
           (apply row 'ok (msg (G_ "{name} is locked") (list 'name name)) (with what locked-text) (lock-fix dl)))
          (else (apply row 'advice (msg (G_ "{name} is not locked") (list 'name name))
                       (with what not-locked-text) (lock-fix dl))))))

(define (login-row r ll)
  (let ((name (msg (G_ "Remote Login")))
        (what (msg (G_ "Makes a new session for whoever logs in from the network"))))
    (cond ((login-on? r ll)
           (apply row 'warning (msg (G_ "Others can log in from the network"))
                  (with what (msg (G_ "with a desktop of their own, on this computer"))) (lock-fix ll)))
          ((and ll (= (field (cdr ll) 'locked) 2))
           (row 'ok (msg (G_ "{name} is locked by the administrator") (list 'name name)) what))
          ((locked? ll)
           (apply row 'ok (msg (G_ "{name} is locked") (list 'name name)) (with what locked-text) (lock-fix ll)))
          (else (apply row 'advice (msg (G_ "{name} is not locked") (list 'name name))
                       (with what not-locked-text) (lock-fix ll))))))

;; --- The report --------------------------------------------------------------

(define (report input)
  (let* ((entries (numbered (section-of input 'collection)))
         (end (first-with 'ra-end entries))
         (desktop (first-with 'ra-desktop entries))
         (locks (keep (lambda (e) (eq? (car (cdr e)) 'ra-lock)) entries))
         (dl (lock-of locks "remote-desktop"))
         (ll (lock-of locks "remote-login"))
         (desktop-on (and desktop (desktop-sharing? desktop dl)))
         (login-on (and desktop (login-on? desktop ll))))
    (cond
     ((not end)
      (list (list 'report (list 'verdict 'unknown)
                  (list 'title (msg (G_ "Remote access could not be looked at")))
                  (list 'description (msg (G_ "Nothing is known about how this computer can be reached from another one."))))))
     ((not desktop)
      ;; Nothing to say: no group on Home either.
      (list (list 'report (list 'verdict 'ok)
                  (list 'title (msg (G_ "No remote access found")))
                  (list 'description (msg (G_ "Nothing the program knows of lets another computer see, control or log in to this one.")))
                  (list 'applies 0))))
     (else
      (list
       (list 'report
             (list 'verdict (if (or desktop-on login-on) 'warning 'ok))
             (list 'title (cond ((and desktop-on login-on)
                                 (msg (G_ "Others can see this desktop and log in from the network")))
                                (desktop-on (msg (G_ "Another computer can see this desktop")))
                                (login-on (msg (G_ "Others can log in from the network")))
                                (else (msg (G_ "Nothing lets another computer in")))))
             (list 'description (msg (G_ "Services that let another computer see or control this desktop, or log in with one of its own. While someone is connected, this program cannot tell them from you."))))
       ;; Home has a row per group (John, 2026-11-29), made from the
       ;; groups below.
       (list 'section (list 'title (msg (G_ "Remote Desktop")))
             (list 'description (msg (G_ "Lets another computer see your desktop, and where it is allowed, control it."))))
       (desktop-row desktop dl)
       (list 'section (list 'title (msg (G_ "Remote Login")))
             (list 'description (msg (G_ "Lets someone log in from the network with a desktop of their own."))))
       (login-row desktop ll))))))
