;; SPDX-License-Identifier: GPL-3.0-only
;; Shared Folder: the report on the collection ("gaudit-orchestrator shared").
;;
;; Evaluated by gaudit-engine in (ice-9 sandbox): pure bindings only, no I/O.
;; The input is data, never code:
;;
;;   (input (system (host "...") (distro "...") (backend "..."))
;;          (level "quick"|"full")
;;          (collection (shared-config (state S) (standard "...") (exists 0|1) (locale "...")
;;                                     (default "...") (names N))
;;                      (shared-folder (name "...") (lang "...") (machine 0|1) (current 0|1)
;;                                     (standard 0|1) (link 0|1) (target "...") (case 0|1)
;;                                     (entries N)) ...
;;                      (shared-service (kind "...") (name "...") (path "...") (guest G) (write W)
;;                                      (outside 0|1)) ...
;;                      (shared-samba (smb1 0|1) (includes 0|1))
;;                      (shared-gnome (password "never"|"on_write"|"always") (networks N) (read 0|1))
;;                      (shared-media (rygel 0|1) (rygel-networks N) (rygel-read 0|1) (rygel-running 0|1)
;;                                    (minidlna 0|1) (minidlna-on 0|1))
;;                      (shared-lock (id "rygel"|"webdav"|"minidlna"|"nfs") (locked 0|1|2)) ...
;;                      (shared-nfs-server (on 0|1) (exports N))
;;                      (shared-ftp (id "...") (on 0|1) (anonymous A) (anon-write A) (local A) (tls A)) ...
;;                      (shared-server (id "...") (on 0|1) (userdir 0|1)) ...
;;                      (shared-remote (read 0|1) (rdp 0|1) (vnc 0|1) (control 0|1) (prompt 0|1)
;;                                     (networks N) (desktop-on 0|1) (login-on 0|1))
;;                      (shared-bluetooth (blueman 0|1))
;;                      (shared-web (program "...") (port N)) ...
;;                      (shared-nfs (path "...") (clients "...") (everyone 0|1) (rw 0|1) (root 0|1)
;;                                  (insecure 0|1) (krb 0|1)) ...
;;                      (shared-secret (path "...") (reason "...") (by "...")) ...
;;                      (shared-secret-scan (folders N) (skipped N) (found N) (more 0|1)
;;                                          (truncated 0|1))
;;                      (shared-end (folders N) (services N) (more 0|1) (usershares 0|1))))
;;
;; state: 0 none set up, 1 set, 2 switched off, 3 could not be read.
;; entries: counted up to 1000, -1 could not be read, -2 on another
;; filesystem than the home folder (a mount), not looked in, since listing
;; it may fetch it over the network. kind: "samba" (a share
;; in smb.conf), "samba-user" (made from the file manager), "gnome" (GNOME
;; Sharing, running).
;;
;; The good practice behind it: what is shared on the local network is
;; gathered in one place, the shared folder. A folder that looks like it is
;; a recommendation, never a warning, since it may be kept on purpose; a
;; service that shares folders is a warning, since people often do not
;; know it runs. Texts are English msgids in the plugin's own text domain
;; (G_, and N_ for a singular and plural pair), with {key} placeholders.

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
(define (msgn forms n . args) (cons 'msgn (append forms (cons n args))))

;; --- Languages -----------------------------------------------------------

;; The languages people here are most likely to have had; others are shown
;; by their code.
(define languages
  (list (cons "" (G_ "English"))
        (cons "nb" (G_ "Norwegian Bokmål"))
        (cons "nn" (G_ "Norwegian Nynorsk"))
        (cons "da" (G_ "Danish"))
        (cons "sv" (G_ "Swedish"))
        (cons "fi" (G_ "Finnish"))
        (cons "is" (G_ "Icelandic"))
        (cons "de" (G_ "German"))
        (cons "nl" (G_ "Dutch"))
        (cons "fr" (G_ "French"))
        (cons "es" (G_ "Spanish"))
        (cons "it" (G_ "Italian"))
        (cons "pt" (G_ "Portuguese"))
        (cons "pl" (G_ "Polish"))
        (cons "uk" (G_ "Ukrainian"))
        (cons "ru" (G_ "Russian"))))

;; "nb_NO" and "nb" alike.
(define (base-lang code)
  (let loop ((i 0))
    (cond ((= i (string-length code)) code)
          ((memv (string-ref code i) '(#\_ #\@ #\.)) (substring code 0 i))
          (else (loop (+ i 1))))))

(define (language code)
  (let ((entry (assoc (base-lang code) languages)))
    (if entry (msg (cdr entry)) (list 'text code))))

;; --- The report ------------------------------------------------------------

(define (row verdict title subtitle . more)
  (append (list 'row (list 'verdict verdict) (list 'title title) (list 'subtitle subtitle)) more))

(define (in-home name) (list 'text (string-append "~/" name)))

(define (config-row c)
  (let ((standard (field c 'standard)))
    (case (field c 'state)
      ((1) (if (= (field c 'exists) 1)
               (row 'ok (list 'text standard)
                    (msg (G_ "The folder for sharing, set in your user folder settings")))
               (row 'advice (list 'text standard)
                    (msg (G_ "Set as the folder for sharing, but it is not there")))))
      ((2) (row 'ok (msg (G_ "The folder for sharing is switched off"))
                (msg (G_ "Your user folder settings point it at the home folder itself"))))
      ((0) (row 'advice (msg (G_ "No folder for sharing is set up"))
                (msg (G_ "Programs that share then choose a folder of their own"))))
      (else (row 'unknown (msg (G_ "Your user folder settings could not be read"))
                 (msg (G_ "They are not written the way the system writes them")))))))

(define (contents f)
  (let ((n (field f 'entries)))
    (cond ((= n -2) (msg (G_ "on another disk or a network folder, not looked in")))
          ((< n 0) (msg (G_ "could not be looked in")))
          ((= n 0) (msg (G_ "empty")))
          ((>= n 1000) (msg (G_ "1000 items or more")))
          (else (msgn (N_ "{n} item" "{n} items") n (list 'n n))))))

(define (folder-subtitle f)
  (let ((lang (list 'lang (language (field f 'lang)))))
    (cond ((= (field f 'link) 1)
           (msg (G_ "A link to {target}") (list 'target (field f 'target))))
          ((= (field f 'case) 1)
           (msg (G_ "The {lang} name in other letters · {contents}") lang
                (list 'contents (contents f))))
          ((= (field f 'current) 0)
           (msg (G_ "An older {lang} name · {contents}") lang (list 'contents (contents f))))
          (else (msg (G_ "The {lang} name · {contents}") lang (list 'contents (contents f)))))))

(define (folder-row entry)
  (let ((n (car entry)) (f (cdr entry)))
    (row 'advice (in-home (field f 'name)) (folder-subtitle f)
         (list 'fix 'tidy (list 'item n)))))

(define (service-subtitle s)
  (let ((name (list 'name (field s 'name)))
        (kind (field s 'kind)))
    (cond ((equal? kind "samba-user") (msg (G_ "Shared from the file manager (Samba) as {name}") name))
          ((equal? kind "gnome") (msg (G_ "Shared by GNOME Sharing, which is running")))
          ((equal? kind "rygel") (msg (G_ "Shared by Media Sharing (Rygel)")))
          ((equal? kind "minidlna") (msg (G_ "Shared by MiniDLNA, which starts at start-up")))
          ((equal? kind "nfs") (msg (G_ "Exported by the NFS server, which starts at start-up")))
          ((equal? kind "rsync") (msg (G_ "A module of rsync's server, which starts at start-up")))
          ((equal? kind "afp") (msg (G_ "A Netatalk volume, shared with Macs")))
          ((equal? kind "apache") (msg (G_ "Your public_html, which Apache serves to the network")))
          ((equal? kind "web") (msg (G_ "Served to the local network by {name}, which you started") name))
          (else (msg (G_ "Shared by Samba as {name}") name)))))

(define (samba? s)
  (let ((kind (field s 'kind))) (or (equal? kind "samba") (equal? kind "samba-user"))))

;; Who can reach it (John, 2026-11-21), as a fact: without a password, and
;; whether others can change what is there.
(define (access s)
  (let ((guest (= (field s 'guest) 1)) (write (= (field s 'write) 1)))
    (cond ((and guest write)
           (msg (G_ "anyone on the local network can open it without a password, and change and delete its files")))
          (guest (msg (G_ "anyone on the local network can open it without a password")))
          (write (msg (G_ "others can change and delete its files")))
          (else #f))))

(define (service-row entry)
  (let* ((n (car entry)) (s (cdr entry)) (a (access s)))
    (if a
        (apply row 'warning (list 'text (field s 'path))
               (msg (G_ "{how} · {access}") (list 'how (service-subtitle s)) (list 'access a))
               ;; GNOME Sharing's fix is on its own row, below.
               (cond ((samba? s) (list (list 'fix 'samba-access (list 'item n))))
                     ((equal? (field s 'kind) "web") (list (list 'fix 'web (list 'item n))))
                     (else '())))
        (row 'warning (list 'text (field s 'path)) (service-subtitle s)))))

;; --- Locked until needed (John, 2026-11-21) -----------------------------------
;;
;; A sharing service masked, so nothing starts it, not Settings nor a
;; program over D-Bus: recommended until there is a clear need for it.

(define (lock-of locks id)
  (let ((l (keep (lambda (e) (equal? (field (cdr e) 'id) id)) locks)))
    (if (null? l) #f (car l))))

(define (locked? lock) (and lock (> (field (cdr lock) 'locked) 0)))

(define (lock-fix lock) (if lock (list (list 'fix 'lock (list 'item (car lock)))) '()))

;; A locked service's row, or #f when it is not locked.
(define (locked-row lock name)
  (cond ((not lock) #f)
        ((= (field (cdr lock) 'locked) 2)
         (row 'ok (msg (G_ "{name} is locked by the administrator") (list 'name name))
              (msg (G_ "For every account on this computer, until the administrator unlocks it"))))
        ((= (field (cdr lock) 'locked) 1)
         (apply row 'ok (msg (G_ "{name} is locked") (list 'name name))
                (msg (G_ "Nothing can start it, not Settings nor another program, until it is unlocked"))
                (lock-fix lock)))
        (else #f)))

(define (not-locked-row lock name subtitle)
  (apply row 'advice (msg (G_ "{name} is not locked") (list 'name name)) subtitle (lock-fix lock)))

(define (gnome-row entry lock)
  (let* ((g (cdr entry)) (nets (field g 'networks)) (pw (field g 'password))
         (name (msg (G_ "GNOME Sharing"))) (lr (locked-row lock name)))
    (cond (lr lr)
          ((= (field g 'read) 0)
           (row 'unknown (msg (G_ "Its settings could not be read"))
                (msg (G_ "Whether it shares, and with a password, is not known"))))
          ((= nets 0)
           (not-locked-row lock name
                (msg (G_ "Settings starts it on no network, but another program can; locking it until you need it is recommended"))))
          ((equal? pw "always")
           (apply row 'ok (msgn (N_ "Switched on for {n} network" "Switched on for {n} networks") nets (list 'n nets))
                  (msg (G_ "A password is needed to open it")) (lock-fix lock)))
          (else
           (apply row 'warning (msgn (N_ "Switched on for {n} network" "Switched on for {n} networks") nets (list 'n nets))
                  (if (equal? pw "never")
                      (msg (G_ "No password: anyone there can open it, and change and delete its files"))
                      (msg (G_ "A password only for changes: anyone there can open it")))
                  (lock-fix lock))))))

(define (join-paths paths)
  (cond ((null? paths) "")
        ((null? (cdr paths)) (car paths))
        (else (string-append (car paths) ", " (join-paths (cdr paths))))))

;; The folders a kind of service shares outside the folder for sharing,
;; which people overlook (John, 2026-11-21): DLNA shares Music, Videos and
;; Pictures by default, not ~/Public.
(define (outside-paths services kind)
  (map (lambda (s) (field s 'path))
       (keep (lambda (s) (and (equal? (field s 'kind) kind) (= (field s 'outside) 1))) services)))

(define (media-shares paths)
  (if (null? paths)
      (msg (G_ "Anyone on the local network can see and play what it shares; it has no password"))
      (msgn (N_ "It shares {folders}, outside the folder for sharing: anyone on the local network can see and play it, without a password"
                "It shares {folders}, outside the folder for sharing: anyone on the local network can see and play them, without a password")
            (length paths) (list 'folders (list 'text (join-paths paths))))))

(define (media-rows entry services locks)
  (let* ((m (cdr entry)) (nets (field m 'rygel-networks))
         (rl (lock-of locks "rygel")) (ml (lock-of locks "minidlna"))
         (rygel-name (msg (G_ "Media Sharing"))) (minidlna-name (list 'text "MiniDLNA"))
         (shares (media-shares (outside-paths services "rygel")))
         (shares-minidlna (media-shares (outside-paths services "minidlna")))
         (rygel
          (cond ((= (field m 'rygel) 0) '())
                ;; Locked, but started by hand and running: it shares all the same.
                ((and (locked? rl) (= (field m 'rygel-running) 0)) (list (locked-row rl rygel-name)))
                ((= (field m 'rygel-read) 0)
                 (list (row 'unknown rygel-name (msg (G_ "Its settings could not be read")))))
                ((= (field m 'rygel-running) 1)
                 (list (apply row 'warning (msg (G_ "Media Sharing is running")) shares (lock-fix rl))))
                ((> nets 0)
                 (list (apply row 'warning (msgn (N_ "Media Sharing is switched on for {n} network"
                                                     "Media Sharing is switched on for {n} networks")
                                                 nets (list 'n nets))
                              shares (lock-fix rl))))
                ;; Off, as far as can be seen: no network chosen in
                ;; Settings, not running when checked, and not locked, so
                ;; another program can still start it (a D-Bus service).
                (else (list (not-locked-row rl rygel-name
                                 (msg (G_ "It is not switched on for any network, and was not running when checked, but another program can start it; locking it until you need it is recommended")))))))
         (minidlna
          (cond ((= (field m 'minidlna) 0) '())
                ((locked? ml) (list (locked-row ml minidlna-name)))
                ((= (field m 'minidlna-on) 1)
                 (list (apply row 'warning (msg (G_ "MiniDLNA starts at start-up")) shares-minidlna
                              (lock-fix ml))))
                (else (list (not-locked-row ml minidlna-name
                                 (msg (G_ "It does not start with the computer, but can be started; locking it until you need it is recommended"))))))))
    (append rygel minidlna)))

;; --- NFS (John, 2026-11-21) -------------------------------------------------------
;;
;; Without Kerberos, NFS takes each computer's word for who a user is: any
;; computer allowed can act as any user but root. Said as facts.

(define (nfs-facts n)
  (let ((parts (append
                (if (= (field n 'krb) 1) '()
                    (list (msg (G_ "each computer's own word for who a user is"))))
                (if (= (field n 'rw) 1) (list (msg (G_ "it can be changed"))) '())
                (if (= (field n 'root) 1) (list (msg (G_ "root on such a computer is root on its files"))) '())
                (if (= (field n 'insecure) 1) (list (msg (G_ "from any port, not only an administrator's"))) '()))))
    parts))

(define (join-msgs parts)
  (cond ((null? parts) (list 'text ""))
        ((null? (cdr parts)) (car parts))
        (else (msg (G_ "{a} · {b}") (list 'a (car parts)) (list 'b (join-msgs (cdr parts)))))))

(define (nfs-row entry on lock)
  (let* ((n (cdr entry))
         (who (if (= (field n 'everyone) 1)
                  (msg (G_ "To every computer that can reach it"))
                  (msg (G_ "To {clients}") (list 'clients (list 'text (field n 'clients))))))
         (facts (nfs-facts n))
         (subtitle (if (null? facts) who (msg (G_ "{who} · {facts}") (list 'who who)
                                              (list 'facts (join-msgs facts))))))
    (apply row (cond ((not on) 'advice) ((null? facts) 'ok) (else 'warning))
           (list 'text (field n 'path))
           (if on subtitle (msg (G_ "Exported, but the NFS server does not start · {what}") (list 'what subtitle)))
           (lock-fix lock))))

;; --- FTP (John, 2026-11-21) --------------------------------------------------------
;;
;; FTP sends passwords and files in clear unless TLS is required; anonymous
;; logins need no password at all. 2 is not known, and said so.

(define (ftp-facts f)
  (append
   (if (= (field f 'anonymous) 1) (list (msg (G_ "anyone can log in without a password"))) '())
   (if (= (field f 'anon-write) 1) (list (msg (G_ "and send files"))) '())
   (if (and (= (field f 'local) 1) (not (= (field f 'tls) 1)))
       (list (msg (G_ "accounts log in with their own password, sent unencrypted"))) '())))

(define (ftp-unknown? f)
  (or (= (field f 'anonymous) 2) (= (field f 'local) 2) (= (field f 'tls) 2)))

(define (ftp-row entry lock)
  (let* ((f (cdr entry)) (name (list 'text (field f 'id))) (lr (locked-row lock name))
         (facts (ftp-facts f)))
    (cond (lr lr)
          ((= (field f 'on) 0)
           (not-locked-row lock name
                (msg (G_ "It does not start with the computer, but can be started; locking it until you need it is recommended"))))
          ((pair? facts)
           (apply row 'warning name (msg (G_ "Starts with the computer · {facts}") (list 'facts (join-msgs facts)))
                  (lock-fix lock)))
          ((ftp-unknown? f)
           (apply row 'unknown name (msg (G_ "Starts with the computer · how it lets people in could not all be read"))
                  (lock-fix lock)))
          (else
           (apply row 'ok name (msg (G_ "Starts with the computer · logins need a password, sent encrypted"))
                  (lock-fix lock))))))

;; --- Other servers (John, 2026-11-21): only that they are there and start --------

(define (server-name id)
  (cond ((equal? id "ksmbd") (msg (G_ "ksmbd, the kernel's SMB server")))
        ((equal? id "rsync") (msg (G_ "rsync's server")))
        ((equal? id "netatalk") (msg (G_ "Netatalk, sharing with Macs (AFP)")))
        ((equal? id "apache2") (list 'text "Apache"))
        (else (list 'text id))))

(define (server-row entry lock)
  (let* ((v (cdr entry)) (name (server-name (field v 'id))) (lr (locked-row lock name)))
    (cond (lr lr)
          ((= (field v 'on) 1)
           (apply row 'warning name
                  (if (= (field v 'userdir) 1)
                      (msg (G_ "Starts with the computer · and serves every account's public_html folder to the network"))
                      (if (member (field v 'id) '("rsync" "netatalk"))
                          (msg (G_ "Starts with the computer · its folders are listed under Shared on the Local Network"))
                          (msg (G_ "Starts with the computer · shares files on the network; how it is set up is not checked"))))
                  (lock-fix lock)))
          (else (not-locked-row lock name
                     (msg (G_ "It does not start with the computer, but can be started; locking it until you need it is recommended")))))))

;; --- Remote desktop (John, 2026-11-21) ---------------------------------------------
;;
;; This program is for the computer in front of the user; a desktop seen or
;; controlled from elsewhere is said as who can reach what.

(define (remote-sharing? r lock)
  (and (= (field r 'read) 1) (or (= (field r 'rdp) 1) (= (field r 'vnc) 1))
       (or (= (field r 'desktop-on) 1) (> (field r 'networks) 0))
       (not (locked? lock))))

(define (remote-rows r dl ll)
  ;; What each is, in plain words, first in every subtitle (John,
  ;; 2026-11-21): one shares the session already logged in to, the other
  ;; makes a new session for whoever logs in.
  (let* ((desktop-name (msg (G_ "Remote Desktop"))) (login-name (msg (G_ "Remote Login")))
         (desktop-what (msg (G_ "Shares the session you are already logged in to")))
         (login-what (msg (G_ "Makes a new session for whoever logs in from the network")))
         (with (lambda (what rest) (msg (G_ "{what} · {rest}") (list 'what what) (list 'rest rest))))
         (locked-text (msg (G_ "locked, so nothing can start it until it is unlocked")))
         (not-locked-text (msg (G_ "not switched on, but it can be; locking it until you need it is recommended"))))
    (list
     (cond ((= (field r 'read) 0)
            (row 'unknown desktop-name (with desktop-what (msg (G_ "its settings could not be read")))))
           ((remote-sharing? r dl)
            (apply row 'warning
                   (if (= (field r 'control) 1)
                       (msg (G_ "Another computer can see and control this desktop"))
                       (msg (G_ "Another computer can see this desktop")))
                   (with desktop-what
                         (if (and (= (field r 'vnc) 1) (= (field r 'prompt) 1) (= (field r 'rdp) 0))
                             (msg (G_ "as you, with everything you are logged in to; VNC asks you before each connection"))
                             (msg (G_ "as you, with everything you are logged in to"))))
                   (lock-fix dl)))
           ((and dl (= (field (cdr dl) 'locked) 2))
            (row 'ok (msg (G_ "{name} is locked by the administrator") (list 'name desktop-name)) desktop-what))
           ((locked? dl)
            (apply row 'ok (msg (G_ "{name} is locked") (list 'name desktop-name))
                   (with desktop-what locked-text) (lock-fix dl)))
           (else (apply row 'advice (msg (G_ "{name} is not locked") (list 'name desktop-name))
                        (with desktop-what not-locked-text) (lock-fix dl))))
     (cond ((and (= (field r 'login-on) 1) (not (locked? ll)))
            (apply row 'warning (msg (G_ "Others can log in from the network"))
                   (with login-what (msg (G_ "with a desktop of their own, on this computer"))) (lock-fix ll)))
           ((and ll (= (field (cdr ll) 'locked) 2))
            (row 'ok (msg (G_ "{name} is locked by the administrator") (list 'name login-name)) login-what))
           ((locked? ll)
            (apply row 'ok (msg (G_ "{name} is locked") (list 'name login-name))
                   (with login-what locked-text) (lock-fix ll)))
           (else (apply row 'advice (msg (G_ "{name} is not locked") (list 'name login-name))
                        (with login-what not-locked-text) (lock-fix ll)))))))

(define (home verdict title subtitle)
  (list 'home (list 'verdict verdict) (list 'title title) (list 'subtitle subtitle)))

;; --- Secrets in folders for sharing (John, 2026-11-19) ------------------------
;;
;; A file that looks like a secret, put by mistake in the folder for
;; sharing, a folder that looks like it, or a folder a service shares.
;; Where a service shares it, others on the local network may fetch it: a
;; warning. In a folder for sharing that nothing shares now, a
;; recommendation: it is the place for what is to be shared, and a service
;; switched on later would share it.

(define secret-kinds
  (list (cons "openssh-private-key" (G_ "SSH private key"))
        (cons "pem-private-key"     (G_ "Private key"))
        (cons "pgp-private-key"     (G_ "PGP private key"))
        (cons "putty-private-key"   (G_ "PuTTY private key"))
        (cons "gnupg-private-key"   (G_ "GnuPG private key"))
        (cons "gnupg1-secret"       (G_ "Old GnuPG secret keyring"))
        (cons "pkcs12"              (G_ "Certificate with private key"))
        (cons "java-keystore"       (G_ "Java keystore"))
        (cons "keepass"             (G_ "KeePass password database"))
        (cons "pass"                (G_ "Password store entry"))
        (cons "gnome-keyring"       (G_ "GNOME keyring"))
        (cons "kwallet"             (G_ "KDE wallet"))
        (cons "browser-passwords"   (G_ "Saved browser passwords"))
        (cons "crypto-wallet"       (G_ "Cryptocurrency wallet"))
        (cons "netrc"               (G_ "Stored logins (.netrc)"))
        (cons "pgpass"              (G_ "PostgreSQL passwords"))
        (cons "mysql-client"        (G_ "MySQL login"))
        (cons "git-credentials"     (G_ "Git passwords"))
        (cons "aws-credentials"     (G_ "AWS keys"))
        (cons "kube-config"         (G_ "Kubernetes credentials"))
        (cons "docker-auth"         (G_ "Docker logins"))
        (cons "github-cli"          (G_ "GitHub login"))
        (cons "rclone"              (G_ "Cloud storage logins (rclone)"))))

(define (secret-kind id)
  (let ((entry (assoc id secret-kinds)))
    (if entry (msg (cdr entry)) (msg (G_ "Looks like a secret")))))

(define (shared-by by)
  (cond ((equal? by "gnome") (msg (G_ "GNOME Sharing shares it on the local network")))
        ((equal? by "rygel") (msg (G_ "Media Sharing (Rygel) shares it on the local network")))
        ((equal? by "minidlna") (msg (G_ "MiniDLNA shares it on the local network")))
        ((equal? by "nfs") (msg (G_ "The NFS server shares it on the network")))
        ((equal? by "rsync") (msg (G_ "rsync's server shares it on the network")))
        ((equal? by "afp") (msg (G_ "Netatalk shares it on the network")))
        ((equal? by "apache") (msg (G_ "Apache serves it to the network")))
        ((equal? by "web") (msg (G_ "A web server you started serves it to the local network")))
        ((equal? by "samba-user") (msg (G_ "shared on the local network from the file manager (Samba)")))
        (else (msg (G_ "Samba shares it on the local network")))))

(define (secret-row entry)
  (let* ((n (car entry)) (f (cdr entry)) (shared (not (equal? (field f 'by) ""))))
    (row (if shared 'warning 'advice) (list 'text (field f 'path))
         (msg (G_ "{kind} · {why}") (list 'kind (secret-kind (field f 'reason)))
              (list 'why (if shared
                             (shared-by (field f 'by))
                             (msg (G_ "in a folder for sharing, which nothing shares now")))))
         (list 'fix (if shared 'secret-shared 'secret-public) (list 'item n)))))

(define (report input)
  (let* ((entries (numbered (section-of input 'collection)))
         (config (first-with 'shared-config entries))
         (end (first-with 'shared-end entries))
         (folders (keep (lambda (e) (eq? (car (cdr e)) 'shared-folder)) entries))
         (others (keep (lambda (e) (= (field (cdr e) 'standard) 0)) folders))
         (service-entries (keep (lambda (e) (eq? (car (cdr e)) 'shared-service)) entries))
         (services (map cdr service-entries))
         ;; GNOME Sharing has a Home row of its own, below.
         (n-guest (length (keep (lambda (s) (and (samba? s) (= (field s 'guest) 1))) services)))
         (samba-entry (let ((e (keep (lambda (e) (eq? (car (cdr e)) 'shared-samba)) entries)))
                        (if (null? e) #f (car e))))
         (smb1 (and samba-entry (= (field (cdr samba-entry) 'smb1) 1)))
         (gnome-entry (let ((e (keep (lambda (e) (eq? (car (cdr e)) 'shared-gnome)) entries)))
                        (if (null? e) #f (car e))))
         (gnome (and gnome-entry (cdr gnome-entry)))
         (locks (keep (lambda (e) (eq? (car (cdr e)) 'shared-lock)) entries))
         ;; Switched on for a network shares only while Settings can start it.
         (gnome-on (and gnome (= (field gnome 'read) 1) (> (field gnome 'networks) 0)
                        (not (locked? (lock-of locks "webdav")))))
         (gnome-open (and gnome-on (not (equal? (field gnome 'password) "always"))))
         (nfs-server (let ((e (keep (lambda (e) (eq? (car (cdr e)) 'shared-nfs-server)) entries)))
                       (if (null? e) #f (cdr (car e)))))
         (nfs-exports (keep (lambda (e) (eq? (car (cdr e)) 'shared-nfs)) entries))
         ;; Exports with something to say (no Kerberos, writable, root, any
         ;; port), while the server starts.
         (nfs-open (if (and nfs-server (= (field nfs-server 'on) 1))
                       (keep (lambda (e) (pair? (nfs-facts (cdr e)))) nfs-exports)
                       '()))
         (nfs-on (pair? nfs-open))
         (ftps (keep (lambda (e) (eq? (car (cdr e)) 'shared-ftp)) entries))
         (servers (keep (lambda (e) (eq? (car (cdr e)) 'shared-server)) entries))
         (servers-on (keep (lambda (e) (= (field (cdr e) 'on) 1)) servers))
         (webs (keep (lambda (e) (eq? (car (cdr e)) 'shared-web)) entries))
         (bluetooth (let ((e (keep (lambda (e) (eq? (car (cdr e)) 'shared-bluetooth)) entries)))
                      (if (null? e) #f (cdr (car e)))))
         (remote (let ((e (keep (lambda (e) (eq? (car (cdr e)) 'shared-remote)) entries)))
                   (if (null? e) #f (cdr (car e)))))
         (remote-desktop-on (and remote (remote-sharing? remote (lock-of locks "remote-desktop"))))
         (remote-login-on (and remote (= (field remote 'login-on) 1)
                               (not (locked? (lock-of locks "remote-login")))))
         (ftp-open (keep (lambda (e) (and (= (field (cdr e) 'on) 1)
                                          (not (locked? (lock-of locks (field (cdr e) 'id))))
                                          (pair? (ftp-facts (cdr e)))))
                         ftps))
         (media-entry (let ((e (keep (lambda (e) (eq? (car (cdr e)) 'shared-media)) entries)))
                        (if (null? e) #f (car e))))
         (media (and media-entry (cdr media-entry)))
         (media-on (and media (or (and (= (field media 'rygel) 1) (= (field media 'rygel-read) 1)
                                       (or (and (> (field media 'rygel-networks) 0)
                                                (not (locked? (lock-of locks "rygel"))))
                                           (= (field media 'rygel-running) 1)))
                                  (= (field media 'minidlna-on) 1))))
         (n-others (length others))
         (n-services (length services))
         (level (let ((l (assq 'level (cdr input)))) (if l (cadr l) "quick")))
         (secrets (keep (lambda (e) (eq? (car (cdr e)) 'shared-secret)) entries))
         (scan (first-with 'shared-secret-scan entries))
         (n-shared-secrets (length (keep (lambda (e) (not (equal? (field (cdr e) 'by) ""))) secrets))))
    (if (or (not config) (not end))
        (list (list 'report (list 'verdict 'unknown)
                    (list 'title (msg (G_ "Your folders could not be looked at")))
                    (list 'description (msg (G_ "Nothing is known about the shared folder.")))))
        (append
         (list (list 'report
                     (list 'verdict (cond ((or smb1 gnome-open media-on nfs-on (pair? ftp-open) (pair? servers-on)
                                              remote-desktop-on remote-login-on
                                              (> (+ n-services n-shared-secrets) 0)) 'warning)
                                          ((= (field config 'state) 3) 'unknown)
                                          (else 'ok)))
                     (list 'title
                           (cond ((> n-services 0)
                                  (msgn (N_ "{n} folder is shared on the local network"
                                            "{n} folders are shared on the local network")
                                        n-services (list 'n n-services)))
                                 ((> n-others 0)
                                  (msgn (N_ "{n} more folder looks like the shared folder"
                                            "{n} more folders look like the shared folder")
                                        n-others (list 'n n-others)))
                                 (else (msg (G_ "There is one folder for sharing")))))
                     (list 'description
                           (msg (G_ "What is shared is best kept in one folder, so it is clear what others on the network can read. A folder that looks like the shared folder is a recommendation: it may be kept on purpose.")))))
         ;; Home: what is shared, which people often do not know; the
         ;; duplicates are recommendations and stay off Home.
         (if (> n-shared-secrets 0)
             (list (home 'warning
                         (msgn (N_ "{n} secret is in a folder shared on the local network"
                                   "{n} secrets are in folders shared on the local network")
                               n-shared-secrets (list 'n n-shared-secrets))
                         (msg (G_ "Move them into a folder of your own"))))
             '())
         (if (> n-guest 0)
             (list (home 'warning
                         (msgn (N_ "{n} shared folder can be opened without a password"
                                   "{n} shared folders can be opened without a password")
                               n-guest (list 'n n-guest))
                         (msg (G_ "Anyone on the local network can open them"))))
             '())
         (if remote-desktop-on
             (list (home 'warning (msg (G_ "Another computer can see this desktop"))
                         (msg (G_ "Remote Desktop is switched on"))))
             '())
         (if remote-login-on
             (list (home 'warning (msg (G_ "Others can log in from the network"))
                         (msg (G_ "Remote Login is switched on"))))
             '())
         (if (pair? servers-on)
             (list (home 'warning
                         (msgn (N_ "{n} other server shares files" "{n} other servers share files")
                               (length servers-on) (list 'n (length servers-on)))
                         (msg (G_ "They start with the computer; how they are set up is not checked"))))
             '())
         (if (pair? ftp-open)
             (list (home 'warning
                         (msgn (N_ "{n} FTP server lets people in openly" "{n} FTP servers let people in openly")
                               (length ftp-open) (list 'n (length ftp-open)))
                         (msg (G_ "Without a password, or with passwords sent unencrypted"))))
             '())
         (if nfs-on
             (list (home 'warning
                         (msgn (N_ "The NFS server shares {n} folder openly" "The NFS server shares {n} folders openly")
                               (length nfs-open) (list 'n (length nfs-open)))
                         (msg (G_ "It takes each computer's own word for who a user is, or lets more in"))))
             '())
         (if media-on
             (let ((n-out (length (keep (lambda (s) (and (member (field s 'kind) '("rygel" "minidlna"))
                                                         (= (field s 'outside) 1)))
                                        services))))
               (list (home 'warning (msg (G_ "Media sharing has no password"))
                           (if (> n-out 0)
                               (msgn (N_ "It shares {n} folder outside the folder for sharing, open to anyone on the local network"
                                         "It shares {n} folders outside the folder for sharing, open to anyone on the local network")
                                     n-out (list 'n n-out))
                               (msg (G_ "Anyone on the local network can see and play what it shares"))))))
             '())
         (if gnome-open
             (list (home 'warning (msg (G_ "GNOME Sharing needs no password"))
                         (msgn (N_ "Switched on for {n} network: anyone on it can open the folder for sharing"
                                   "Switched on for {n} networks: anyone on them can open the folder for sharing")
                               (field gnome 'networks) (list 'n (field gnome 'networks)))))
             '())
         (if smb1
             (list (home 'warning (msg (G_ "Samba accepts SMB1, an old version of its protocol"))
                         (msg (G_ "Newer computers do not need it"))))
             '())
         (if (> n-services 0)
             (list (home 'warning
                         (msgn (N_ "{n} folder is shared on the local network"
                                   "{n} folders are shared on the local network")
                               n-services (list 'n n-services))
                         (msg (G_ "Check that the sharing is meant"))))
             (list (home (if (= (field config 'state) 3) 'unknown 'ok)
                         (if (= (field config 'state) 1)
                             (msg (G_ "{folder} is the folder for sharing")
                                  (list 'folder (field config 'standard)))
                             (msg (G_ "No folder is shared")))
                         (msg (G_ "Nothing needs attention")))))
         (list (list 'section (list 'title (msg (G_ "The Folder for Sharing")))
                     (list 'description (msg (G_ "The one your desktop uses for what you share with others on the local network.")))))
         (list (config-row config))
         (if (> n-others 0)
             (cons (list 'section (list 'title (msg (G_ "Folders That Look Like It")))
                         (list 'description (msg (G_ "Their names are ones the folder for sharing has had, in another language or an older version. Two such folders make it unclear which one is shared."))))
                   (map folder-row others))
             '())
         (if (> n-services 0)
             (cons (list 'section (list 'title (msg (G_ "Shared on the Local Network")))
                         (list 'description (msg (G_ "Others on the same network can read what is in these folders, at home or on a café's Wi-Fi."))))
                   (map service-row service-entries))
             '())
         ;; Web servers the user started (John, 2026-11-22), serving their
         ;; own pages to the local network: a recommendation to keep them
         ;; to this computer, never on Home. Those that serve files are
         ;; shared folders, above.
         (if (pair? webs)
             (cons (list 'section (list 'title (msg (G_ "Web Servers You Started")))
                         (list 'description (msg (G_ "Programs for making a site or an app, listening for the whole local network rather than this computer only. Shown only while they run."))))
                   (map (lambda (e)
                          (row 'advice (list 'text (field (cdr e) 'program))
                               (msg (G_ "Listens on port {port} for the whole local network") (list 'port (field (cdr e) 'port)))
                               (list 'fix 'web (list 'item (car e)))))
                        webs))
             '())
         (if gnome
             (list (list 'section (list 'title (msg (G_ "GNOME Sharing")))
                         (list 'description (msg (G_ "Shares the folder for sharing with others on the local network, on the networks it is switched on for, in Settings under Sharing."))))
                   (gnome-row gnome-entry (lock-of locks "webdav")))
             '())
         (if media
             (cons (list 'section (list 'title (msg (G_ "Media Sharing (DLNA)")))
                         (list 'description (msg (G_ "Lets televisions, speakers and other devices on the local network play your music, videos and pictures. DLNA has no password at all: whatever is shared, anyone on the network can see."))))
                   (media-rows media-entry services locks))
             '())
         ;; Bluetooth (John, 2026-11-21): GNOME receives files only while
         ;; its Bluetooth page is open, so there is nothing to lock; said
         ;; as how it works. Blueman's agent runs while Blueman does.
         (if bluetooth
             (cons (list 'section (list 'title (msg (G_ "Bluetooth")))
                         (list 'description (msg (G_ "Phones and other devices nearby can send files to this computer over Bluetooth."))))
                   (append
                    (list (row 'ok (msg (G_ "Files are received only while the Bluetooth page in Settings is open"))
                               (msg (G_ "From a paired device without asking, into Downloads; from others only if you accept"))))
                    (if (= (field bluetooth 'blueman) 1)
                        (list (row 'advice (msg (G_ "Blueman can receive files whenever it runs"))
                                   (msg (G_ "Its own settings decide whether it asks first"))))
                        '())))
             '())
         (if remote
             (cons (list 'section (list 'title (msg (G_ "Remote Desktop")))
                         (list 'description (msg (G_ "Lets another computer see or control this desktop, or log in with one of its own. While someone is connected, this program cannot tell them from you."))))
                   (remote-rows remote (lock-of locks "remote-desktop") (lock-of locks "remote-login")))
             '())
         (if (pair? servers)
             (cons (list 'section (list 'title (msg (G_ "Other Servers")))
                         (list 'description (msg (G_ "Servers that share files with other computers. The program checks only that they are there and start, not how they are set up."))))
                   (map (lambda (e) (server-row e (lock-of locks (field (cdr e) 'id)))) servers))
             '())
         (if (pair? ftps)
             (cons (list 'section (list 'title (msg (G_ "FTP")))
                         (list 'description (msg (G_ "Lets other computers fetch, and maybe send, files. Unless TLS is required, FTP sends passwords and files unencrypted."))))
                   (map (lambda (e) (ftp-row e (lock-of locks (field (cdr e) 'id)))) ftps))
             '())
         (if nfs-server
             (let* ((lock (lock-of locks "nfs")) (on (= (field nfs-server 'on) 1))
                    (lr (locked-row lock (msg (G_ "The NFS server")))))
               (cons (list 'section (list 'title (msg (G_ "NFS")))
                           (list 'description (msg (G_ "Shares folders with other computers, mostly Linux and macOS, as /etc/exports names them."))))
                     (append
                      (cond (lr (list lr))
                            ((and (not on) (null? nfs-exports))
                             (list (not-locked-row lock (msg (G_ "The NFS server"))
                                        (msg (G_ "It is installed and exports nothing; locking it until you need it is recommended")))))
                            ((not on)
                             (list (not-locked-row lock (msg (G_ "The NFS server"))
                                        (msg (G_ "It does not start with the computer, but can be started; locking it until you need it is recommended")))))
                            (else '()))
                      (map (lambda (e) (nfs-row e on lock)) nfs-exports))))
             '())
         (if gnome-on
             (list (list 'note (msg (G_ "GNOME Sharing sends files, and the password when one is set, unencrypted over the network, so others on it can see what is sent."))))
             '())
         (if smb1
             (list (list 'section (list 'title (msg (G_ "How Samba Is Set Up")))
                         (list 'description (msg (G_ "Samba shares folders with Windows, macOS and other computers on the local network."))))
                   (row 'warning (msg (G_ "SMB1 is accepted"))
                        (msg (G_ "An old version of the protocol, with known weaknesses, which newer computers do not need"))
                        (list 'fix 'samba-smb1 (list 'item (car samba-entry)))))
             '())
         (if (and samba-entry (= (field (cdr samba-entry) 'includes) 1))
             (list (list 'note (msg (G_ "Samba's settings include other files, which the program does not read, so what they set is not shown."))))
             '())
         (if scan
             (cons (list 'section (list 'title (msg (G_ "Secrets in Folders for Sharing")))
                         (list 'description (msg (G_ "Files that look like secrets, such as keys and stored logins, put in a folder for sharing, often by mistake. What a service shares, others on the local network can fetch."))))
                   (if (null? secrets)
                       (list (row 'ok (msg (G_ "No secrets found in the folders for sharing"))
                                  (msgn (N_ "{n} folder searched" "{n} folders searched")
                                        (field scan 'folders) (list 'n (field scan 'folders)))))
                       (map secret-row secrets)))
             '())
         (if (and scan (> (field scan 'skipped) 0))
             (list (list 'note (msgn (N_ "{n} folder was not searched: it is on another disk or a network folder, or a link, and looking in it may fetch it over the network."
                                         "{n} folders were not searched: they are on another disk or a network folder, or links, and looking in them may fetch them over the network.")
                                     (field scan 'skipped) (list 'n (field scan 'skipped)))))
             '())
         (if (and scan (equal? level "quick") (> n-services 0))
             (list (list 'note (msg (G_ "Other folders a service shares are searched for secrets in the full report, and on Home at the Thorough level."))))
             '())
         (if (and scan (= (field scan 'truncated) 1))
             (list (list 'note (msg (G_ "The search for secrets stopped at its limit in a large folder, so not every file was looked at."))))
             '())
         (if (and scan (= (field scan 'more) 1))
             (list (list 'note (msg (G_ "Only the first secrets found are listed; there are more."))))
             '())
         (if (= (field end 'usershares) 1)
             (list (list 'note (msg (G_ "Folders shared from the file manager could not be read: your account may not read where Samba keeps them."))))
             '())
         (if (= (field end 'more) 1)
             (list (list 'note (msg (G_ "There were more than could be listed."))))
             '())))))
