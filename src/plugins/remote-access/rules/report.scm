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
;;                      (ra-ssh (installed 0|1) (enabled 0|1) (read 0|1) (incomplete 0|1) (match 0|1)
;;                              (password 0|1) (kbd 0|1) (pam 0|1) (pubkey 0|1) (empty 0|1)
;;                              (root 0..3) (methods 0..4) (sk-only 0|1) (verify 0|1)
;;                              (penalties 0|1) (version N) (own -2..1) (port N))
;;                      (ra-ssh-keys (read 0|1|2) (security N) (verify N) (files N) (unknown N))
;;                      (ra-end (desktop 0|1))))
;;
;; Services that let another computer see, control or log in to this one,
;; apart from Shared Folders, which is about files. This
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

(define (entry-number head entries)
  (cond ((null? entries) #f)
        ((eq? (car (cdar entries)) head) (caar entries))
        (else (entry-number head (cdr entries)))))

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

;; --- GNOME's remote desktop ------------------------------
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

;; --- SSH -----------------------------------------------------
;;
;; The kind of access is a choice, not a judgment: a computer reached from
;; elsewhere has a pattern of use that decides what is reasonable. So the
;; kinds are said as what the server requires to log in, and only what is
;; below every kind is a warning: logging in with an empty password. A
;; setup that proves less than a security key is a recommendation, never a
;; warning. What the server reads from a Match block (exceptions for some
;; users or addresses) is not read here, so a setup that looks strict with
;; one is unknown, not fine.

(define (msgn forms n . args) (cons 'msgn (append forms (cons n args))))

(define (password-possible? s)
  (or (= (field s 'password) 1) (and (= (field s 'kbd) 1) (= (field s 'pam) 1))))

;; Whether repeated failed logins slow a source down: PerSourcePenalties is
;; on by default from OpenSSH 9.8 (version 908) and off with "no". 'unknown
;; when the version could not be read.
(define (slows? s)
  (cond ((= (field s 'penalties) 0) #f)
        ((= (field s 'version) 0) 'unknown)
        (else (>= (field s 'version) 908))))

(define (port-text s)
  (if (= (field s 'port) 0)
      (list 'upcase (msg (G_ "on several ports")))
      (list 'upcase (msg (G_ "on port {port}") (list 'port (field s 'port))))))

(define (ssh-kind s)
  (cond ((and (= (field s 'empty) 1) (password-possible? s)) 'empty)
        ((= (field s 'methods) 4) 'unclear)
        ((and (= (field s 'pubkey) 0) (not (password-possible? s))) 'closed)
        ((and (= (field s 'sk-only) 1) (= (field s 'verify) 1) (not (password-possible? s))
              (not (= (field s 'methods) 3))) 'security-key)
        ((= (field s 'methods) 1) 'key-and-password)
        ((password-possible? s) 'password)
        (else 'key)))

(define (ssh-row s item)
  (let* ((kind (ssh-kind s))
         (port (port-text s))
         (exceptions (= (field s 'match) 1))
         (sub (lambda (what) (with port what)))
         (brake (list (list 'fix 'brake (list 'item item)))))
    (cond
     ((or (= (field s 'read) 0) (= (field s 'incomplete) 1))
      (row 'unknown (msg (G_ "The SSH setup could not be read completely"))
           (with port (msg (G_ "a file it includes could not be read, so what is shown may be incomplete")))))
     ((eq? kind 'empty)
      (row 'warning (msg (G_ "SSH accepts a login with an empty password"))
           (with port (msg (G_ "anyone who can reach the server can log in to an account without a password")))))
     ((eq? kind 'unclear)
      (row 'unknown (msg (G_ "How SSH logs people in could not be told"))
           (with port (msg (G_ "the setting for which ways of logging in are required is not one the program understands")))))
     ((eq? kind 'closed)
      (row 'ok (msg (G_ "SSH lets nobody log in")) (sub (msg (G_ "neither keys nor a password are accepted")))))
     (exceptions
      (row 'unknown (msg (G_ "SSH has exceptions the program does not read"))
           (with port (msg (G_ "a Match block in the setup gives other rules for some users or addresses")))))
     ((eq? kind 'security-key)
      (row 'ok (msg (G_ "SSH requires a security key"))
           (sub (msg (G_ "only security keys are accepted, with a PIN or fingerprint, and no password")))))
     ((eq? kind 'key-and-password)
      (row 'ok (msg (G_ "SSH requires a key and a password"))
           (sub (msg (G_ "both are required, one after the other")))))
     ((eq? kind 'key)
      (row 'ok (msg (G_ "SSH requires a key"))
           (sub (msg (G_ "no password is accepted; a key file can be copied, so keep it on a machine you trust")))))
     ((eq? (slows? s) #f)
      (apply row 'warning (msg (G_ "SSH accepts a password, and nothing slows guessing"))
           (sub (msg (G_ "a password can be tried again and again from the same address; the server refuses an address that keeps failing only from OpenSSH 9.8, and only while that is not switched off")))
           brake))
     (else
      (apply row 'advice (msg (G_ "SSH accepts a password"))
           (sub (msg (G_ "a password can be tried again and again from anywhere the server can be reached; keys, a security key best, are recommended")))
           brake)))))

;; The program's own brake (a drop-in it wrote), when it is in place, so it
;; can be changed or taken away; and when something else overrides it.
(define (brake-rows s item)
  (let ((own (field s 'own)))
    (cond
     ((= own -2)
      (list (row 'advice (msg (G_ "A file named like the program's SSH setting is there"))
                 (with (port-text s) (msg (G_ "the program did not write it, so it leaves it alone")))
                 (list 'fix 'brake (list 'item item)))))
     ((< own 0) '())
     ((= (field s 'penalties) 0)
      (list (row 'warning (msg (G_ "Another setting switches off what the program set up for SSH"))
                 (with (port-text s) (msg (G_ "the server refuses no address that keeps failing, whatever the program's file says")))
                 (list 'fix 'brake (list 'item item)))))
     (else
      (list (row 'ok (if (= own 1)
                         (msg (G_ "SSH refuses an address that keeps failing: strict"))
                         (msg (G_ "SSH refuses an address that keeps failing: standard")))
                 (with (port-text s) (msg (G_ "set up by the program")))
                 (list 'fix 'brake (list 'item item))))))))

(define (root-rows s)
  (if (and (= (field s 'root) 3) (not (eq? (ssh-kind s) 'empty)))
      (list (row 'advice (msg (G_ "SSH lets root log in directly"))
                 (with (port-text s) (msg (G_ "logging in as yourself and becoming administrator afterwards shows who did what")))))
      '()))

(define (keys-rows k)
  (if (not k)
      '()
      (let ((read (field k 'read)))
        (cond
         ((= read 0)
          (list (row 'ok (msg (G_ "No keys are set up to log in to your account")) (msg (G_ "there is no authorized_keys file")))))
         ((= read 2)
          (list (row 'unknown (msg (G_ "The keys for your account could not be read"))
                     (msg (G_ "the file is a link, not yours, or too large")))))
         (else
          (let ((sec (field k 'security)) (ver (field k 'verify)) (files (field k 'files)) (unk (field k 'unknown)))
            (let ((parts (append
                          (if (> sec 0) (list (msgn (N_ "{n} security key" "{n} security keys") sec (list 'n sec))) '())
                          (if (> ver 0) (list (msgn (N_ "{n} of them asks for a PIN or fingerprint" "{n} of them ask for a PIN or fingerprint") ver (list 'n ver))) '())
                          (if (> files 0) (list (msgn (N_ "{n} key file" "{n} key files") files (list 'n files))) '())
                          (if (> unk 0) (list (msgn (N_ "{n} line not understood" "{n} lines not understood") unk (list 'n unk))) '()))))
              (list (row (if (> unk 0) 'unknown 'ok) (msg (G_ "Keys that may log in to your account"))
                         (if (null? parts)
                             (msg (G_ "the file holds no keys"))
                             (cons 'join (cons (list 'upcase (car parts)) (cdr parts)))))))))))))

;; --- The report --------------------------------------------------------------

;; The same on every report, an empty one too; why it is empty is its lead.
(define what-it-does
  (msg (G_ "The program reads which services let another computer see, control or log in to this one, and what whoever reaches them must prove.")))

(define (report input)
  (let* ((entries (numbered (section-of input 'collection)))
         (end (first-with 'ra-end entries))
         (ssh (first-with 'ra-ssh entries))
         (ssh-keys (first-with 'ra-ssh-keys entries))
         (ssh-item (entry-number 'ra-ssh entries))
         (ssh-row-now (and ssh (= (field ssh 'enabled) 1) (ssh-row ssh ssh-item)))
         (ssh-warn (and ssh-row-now (eq? (cadr (cadr ssh-row-now)) 'warning)))
         (desktop (first-with 'ra-desktop entries))
         (locks (keep (lambda (e) (eq? (car (cdr e)) 'ra-lock)) entries))
         (dl (lock-of locks "remote-desktop"))
         (ll (lock-of locks "remote-login"))
         (desktop-on (and desktop (desktop-sharing? desktop dl)))
         (login-on (and desktop (login-on? desktop ll))))
    (cond
     ((not end)
      (list (list 'report (list 'verdict 'unknown)
                  (list 'title (msg (G_ "Remote access could not be checked")))
                  (list 'description what-it-does)
                  (list 'lead (msg (G_ "Nothing is known about how this computer can be reached from another one."))))))
     ((and (not desktop) (not ssh))
      ;; Nothing to say: no group on Home either.
      (list (list 'report (list 'verdict 'ok)
                  (list 'title (msg (G_ "No remote access found")))
                  (list 'description what-it-does)
                  (list 'lead (msg (G_ "Nothing the program knows of lets another computer see, control or log in to this one.")))
                  (list 'applies 0))))
     (else
      (cons
       (list 'report
             (list 'verdict (if (or desktop-on login-on ssh-warn) 'warning 'ok))
             (list 'title (cond (ssh-warn (cadr (caddr ssh-row-now)))
                                ((and desktop-on login-on)
                                 (msg (G_ "Others can see this desktop and log in from the network")))
                                (desktop-on (msg (G_ "Another computer can see this desktop")))
                                (login-on (msg (G_ "Others can log in from the network")))
                                ((and ssh (= (field ssh 'enabled) 1)) (msg (G_ "Another computer can log in over SSH")))
                                (else (msg (G_ "Nothing lets another computer in")))))
             (list 'description what-it-does)
                     (list 'lead (msg (G_ "One group for each service found on this computer, and what each lets another computer do."))))
       (append
        ;; Why it matters.
        (list (list 'note (msg (G_ "While someone is connected from another computer, the program cannot tell them from you. A service that lets others in is best kept off until it is needed.")) (list 'more "Remote-Access")))
        (if desktop
            (list
             ;; Home has a row per group, made from the
             ;; groups below.
             (list 'section (list 'title (msg (G_ "Remote Desktop")))
                   (list 'description (msg (G_ "Lets another computer see your desktop, and where it is allowed, control it."))) (list 'more "Locked-Until-Needed"))
             (desktop-row desktop dl)
             (list 'section (list 'title (msg (G_ "Remote Login")))
                   (list 'description (msg (G_ "Lets someone log in from the network with a desktop of their own."))) (list 'more "Locked-Until-Needed"))
             (login-row desktop ll))
            '())
        (if ssh
            (append
             (list (list 'section (list 'title (msg (G_ "SSH")))
                         (list 'description (msg (G_ "Lets someone log in from the network with a terminal. This concerns how the server is set up; who can reach it is the firewall's."))) (list 'more "Remote-Access-SSH-Logins"))
                   (if (= (field ssh 'enabled) 1)
                       (ssh-row ssh ssh-item)
                       (row 'ok (msg (G_ "The SSH server is not started with the computer"))
                            (msg (G_ "it is installed, but nothing starts it")))))
             (if (= (field ssh 'enabled) 1) (append (brake-rows ssh ssh-item) (root-rows ssh)) '())
             (if (= (field ssh 'enabled) 1)
                 (cons (list 'section (list 'title (msg (G_ "Keys for Your Account")))
                             (list 'description (msg (G_ "Which [[keys|Glossary#key]] may log in to your own account over SSH. Only counted, never shown."))) (list 'info))
                       (keys-rows ssh-keys))
                 '()))
            (quote ()))))))))
