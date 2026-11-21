;; SPDX-License-Identifier: GPL-3.0-only
;; Cloud Services: the report on the collection ("gaudit-orchestrator cloud").
;;
;; Evaluated by gaudit-engine in (ice-9 sandbox): pure bindings only, no I/O.
;; The input is data, never code:
;;
;;   (input (system (host "...") (distro "...") (backend "..."))
;;          (level "quick"|"full")
;;          (collection (cloud-folder (client "...") (service "...") (how N) (path "...")
;;                                    (name "...") (encrypted 0|1) (via "...") (disk "...")
;;                                    (gathered 0|1)) ...
;;                      (cloud-unit (file "...") (path "...") (enabled 0|1) (mounted 0|1)) ...
;;                      (cloud-plain (remote "...") (status 0|1|2) (count N) (more 0|1)) ...
;;                      (cloud-secret (service "...") (remote "...") (path "...") (reason "...")
;;                                    (by-name 0|1)) ...
;;                      (cloud-secret-scan (folders N) (found N) (more 0|1) (truncated 0|1))
;;                      (cloud-names (remote "...") (status 0|1) (looked N) (found N) (more 0|1)
;;                                   (truncated 0|1)) ...
;;                      (cloud-end (count N) (more 0|1) (gathering "...") (gatherings N)
;;                                 (rclone-unreadable 0|1))))
;;
;; A cloud-unit is a systemd user unit that mounts an rclone remote at
;; login (rclone-*.service). One whose folder is not mounted is a warning:
;; until it is, the folder is an ordinary empty one, and what is put there
;; stays on the computer, unencrypted.
;;
;; A cloud-plain is what a click on the service's page found (never the
;; collection itself, since it asks the service): how many files and
;; folders the remote has at its top level outside the encrypted folder.
;; Status 0 counted, 1 could not be found out, 2 the encryption covers the
;; whole remote. Any is a warning: the provider can read them (John,
;; 2026-11-19).
;;
;; how: 0 the client's settings name the folder, 1 its default folder is
;; there, 2 installed only, 3 mounted, 4 set up without a folder of its own.
;;
;; The good practice (AGENTS.md, the cloud plugin): files encrypted before
;; they leave (zero-knowledge), a jurisdiction with strong privacy, open
;; source, and a client the system keeps up to date. A service where the
;; provider can read the files is a warning (John, 2026-11-19), and so is a
;; client whose login is made by, or kept at, a web service of its own, or
;; not documented: that service can reach every file. A client the system
;; does not keep up to date (an AppImage) is a recommendation. Only properties that can be checked are said,
;; never lawsuits or reputation. Texts are English msgids in the plugin's
;; own text domain, with {key} placeholders.

;; --- What is known of each service and client (checked 2026-11-19) -----
;;
;; Sources: Dropbox's help on encrypted team folders (Business Plus,
;; Advanced, Enterprise only); Google Workspace's client-side encryption
;; (some Workspace editions only, not personal accounts); OneDrive's
;; Personal Vault (a second login, Microsoft holds the keys); MEGA's
;; licence (MEGA Limited Code Review Licence: for review only; the SDK is
;; BSD); pCloud's Crypto folder (paid); Tresorit (zero-knowledge, Swiss
;; Post); Nextcloud's end-to-end encryption (per folder, optional); ownCloud
;; (none of its own found); Jottacloud (its encryption not confirmed);
;; abraunegg/onedrive and rclone (the login made on the machine, the token
;; kept there); Insync (how its login is made is not documented).

(define services
  ;; id         name               encryption  where the provider is
  (list (list "dropbox"      "Dropbox"      'no       'usa)
        (list "nextcloud"    "Nextcloud"    'optional 'server)
        (list "owncloud"     "ownCloud"     'no       'server)
        (list "mega"         "MEGA"         'yes      'nz)
        (list "pcloud"       "pCloud"       'paid     'switzerland)
        (list "tresorit"     "Tresorit"     'yes      'switzerland)
        (list "onedrive"     "OneDrive"     'no       'usa)
        (list "google-drive" "Google Drive" 'no       'usa)
        (list "jottacloud"   "Jottacloud"   'unknown  'norway)
        (list "proton-drive" "Proton Drive" 'yes      'switzerland)
        (list "webdav"       "WebDAV"       'unknown  'server)))

(define clients
  ;; id          name                  its own  source    upkeep     login
  (list (list "dropbox"   "Dropbox"            #t 'closed  'unknown  'local)
        (list "nextcloud" "Nextcloud"          #t 'open    'unknown  'local)
        (list "owncloud"  "ownCloud"           #t 'open    'unknown  'local)
        (list "megasync"  "MEGAsync"           #t 'review  'unknown  'local)
        (list "pcloud"    "pCloud"             #t 'closed  'appimage 'local)
        (list "tresorit"  "Tresorit"           #t 'closed  'unknown  'local)
        (list "onedrive"  "the onedrive client" #f 'open   'unknown  'local)
        (list "insync"    "Insync"             #f 'closed  'unknown  'undocumented)
        (list "jotta-cli" "jotta-cli"          #t 'unknown 'unknown  'local)
        (list "rclone"    "rclone"             #f 'open    'unknown  'local)))

;; --- Reading the input ---------------------------------------------------

(define (field item key)
  (let ((entry (assq key (cdr item))))
    (and entry (cadr entry))))

(define (section-of input key)
  (let ((entry (assq key (cdr input))))
    (if entry (cdr entry) '())))

(define (keep pred lst)
  (cond ((null? lst) '())
        ((pred (car lst)) (cons (car lst) (keep pred (cdr lst))))
        (else (keep pred (cdr lst)))))

(define (first-with head items)
  (cond ((null? items) #f)
        ((eq? (car (car items)) head) (car items))
        (else (first-with head (cdr items)))))

(define (msg text . args) (cons 'msg (cons text args)))
(define (msgn forms n . args) (cons 'msgn (append forms (cons n args))))

(define (service-of id) (or (assoc id services) (list id id 'unknown 'unknown)))
(define (client-of id) (or (assoc id clients) (list id id #t 'unknown 'unknown 'undocumented)))

;; --- What each property is called ---------------------------------------------

(define (law-text where)
  (case where
    ((usa) (msg (G_ "under the law of the USA")))
    ((switzerland) (msg (G_ "under Swiss law")))
    ((norway) (msg (G_ "under Norwegian law")))
    ((nz) (msg (G_ "under the law of New Zealand")))
    (else (msg (G_ "under the law where its server is")))))

;; Encrypted by rclone: what is mounted is the crypt remote (the private
;; disk), or, for a setup not mounted, a crypt remote is over it. The
;; remote mounted itself (the shareable disk) is not, whatever is over it:
;; each disk is judged for itself (John, 2026-11-20).
(define (rclone-encrypted? f)
  (let ((disk (field f 'disk)))
    (or (equal? disk "private")
        (and (equal? disk "") (= (field f 'encrypted) 1)))))

(define (encryption-text f kind)
  (cond ((rclone-encrypted? f) (msg (G_ "contents and names encrypted before they leave the computer")))
        ((eq? kind 'yes) (msg (G_ "encrypted before it leaves the computer")))
        ((eq? kind 'optional) (msg (G_ "the provider can read it unless a folder is set to be encrypted")))
        ((eq? kind 'paid) (msg (G_ "the provider can read it, except in a paid encrypted folder")))
        ((eq? kind 'no) (msg (G_ "the provider can read it")))
        (else (msg (G_ "whether the provider can read it is not known")))))

(define (where-text f)
  (let ((path (list 'path (field f 'path))))
    (case (field f 'how)
      ((0) (msg (G_ "{path}") path))
      ((1) (msg (G_ "Probably {path}, its usual folder") path))
      ((3) (msg (G_ "Mounted at {path}") path))
      ((4) (msg (G_ "Set up as {name}, without a folder of its own") (list 'name (field f 'name))))
      (else (msg (G_ "Installed; where its folder is cannot be seen"))))))

;; --- Judging one finding ------------------------------------------------------

(define (encrypted? f kind)
  (or (rclone-encrypted? f) (eq? kind 'yes)))

(define (verdict-of f)
  (let* ((s (service-of (field f 'service)))
         (c (client-of (field f 'client)))
         (login (list-ref c 5))
         (upkeep (list-ref c 4)))
    (cond ((not (eq? login 'local)) 'warning)
          ((not (encrypted? f (list-ref s 2))) 'warning)
          ((eq? upkeep 'appimage) 'advice)
          (else 'ok))))

(define (title-of f)
  (let* ((s (service-of (field f 'service)))
         (c (client-of (field f 'client))))
    (if (list-ref c 2)
        (list 'text (list-ref s 1))
        (msg (G_ "{service} through {client}") (list 'service (list 'text (list-ref s 1)))
             (list 'client (list 'text (list-ref c 1)))))))

(define (subtitle-of f)
  (let* ((s (service-of (field f 'service)))
         (c (client-of (field f 'client)))
         (login (list-ref c 5)))
    (if (not (eq? login 'local))
        (msg (G_ "{where} · where its login is made, and who keeps it, is not documented")
             (list 'where (where-text f)))
        (msg (G_ "{where} · {encryption} · {law}")
             (list 'where (where-text f))
             (list 'encryption (encryption-text f (list-ref s 2)))
             (list 'law (law-text (list-ref s 3)))))))

(define (row-of f)
  (list 'row (list 'verdict (verdict-of f)) (list 'title (title-of f))
        (list 'subtitle (subtitle-of f))))

;; The services Set Up With rclone knows; the same as
;; gaudit_cloud_setup_services in common/cloud-io.c (tests/test_cloud.c
;; holds them equal).
(define setup-services '("jottacloud" "dropbox"))

;; The services rclone reaches that nothing mounts at login: no unit by a
;; name the setup page gives it (rclone-<service>.service, or -private and
;; -shared for an encrypted service's two disks), and none that mounts
;; where rclone has it mounted now. A unit there but switched off is its
;; own row, so it counts as there.
(define (unit-for? units f)
  (let* ((base (string-append "rclone-" (field f 'service)))
         (files (list (string-append base ".service") (string-append base "-private.service")
                      (string-append base "-shared.service"))))
    (let loop ((us units))
      (cond ((null? us) #f)
            ((or (member (field (car us) 'file) files)
                 (and (not (equal? (field f 'path) ""))
                      (equal? (field (car us) 'path) (field f 'path))))
             #t)
            (else (loop (cdr us)))))))

(define (not-at-login found units)
  (let loop ((fs found) (seen '()) (out '()))
    (cond ((null? fs) (reverse out))
          ((or (not (equal? (field (car fs) 'client) "rclone"))
               (member (field (car fs) 'service) seen))
           (loop (cdr fs) seen out))
          (else
           (let ((sv (field (car fs) 'service)))
             ;; Any finding of the service may name the mount or the unit.
             (if (let any ((gs found))
                   (cond ((null? gs) #f)
                         ((and (equal? (field (car gs) 'client) "rclone")
                               (equal? (field (car gs) 'service) sv)
                               (unit-for? units (car gs)))
                          #t)
                         (else (any (cdr gs)))))
                 (loop (cdr fs) (cons sv seen) out)
                 (loop (cdr fs) (cons sv seen) (cons (car fs) out))))))))

(define (home verdict title subtitle)
  (list 'home (list 'verdict verdict) (list 'title title) (list 'subtitle subtitle)))

;; --- Files outside the encrypted folder ---------------------------------------

;; Each item with its position in the collection, which a fix names.
(define (numbered items)
  (let loop ((items items) (n 0) (acc '()))
    (if (null? items)
        (reverse acc)
        (loop (cdr items) (+ n 1) (cons (cons n (car items)) acc)))))

(define (plain-for items remote)
  (cond ((null? items) #f)
        ((and (eq? (car (car items)) 'cloud-plain) (equal? (field (car items) 'remote) remote))
         (car items))
        (else (plain-for (cdr items) remote))))

(define (has-unit? units file)
  (cond ((null? units) #f)
        ((equal? (field (car units) 'file) file) #t)
        (else (has-unit? (cdr units) file))))

;; The shareable disk set up: the plain remote reachable from here too.
(define (shareable-unit? units f)
  (has-unit? units (string-append "rclone-" (field f 'service) "-shared.service")))

(define (shareable? items units f)
  (or (shareable-unit? units f)
      (let any ((is items))
        (cond ((null? is) #f)
              ((and (eq? (car (car is)) 'cloud-folder)
                    (equal? (field (car is) 'client) "rclone")
                    (equal? (field (car is) 'name) (field f 'name))
                    (equal? (field (car is) 'disk) "plain"))
               #t)
              (else (any (cdr is)))))))

(define (service-name f) (list 'text (list-ref (service-of (field f 'service)) 1)))

(define (plain-title f p)
  (let ((sv (list 'service (service-name f))))
    (cond ((not p) (msg (G_ "Unencrypted files at {service} are not looked for") sv))
          ((= (field p 'status) 2) (msg (G_ "Everything at {service} is under the encryption") sv))
          ((= (field p 'status) 1)
           (msg (G_ "Whether {service} has unencrypted files could not be found out") sv))
          ((= (field p 'more) 1)
           (msg (G_ "More than {n} files and folders at {service} are not encrypted")
                (list 'n (field p 'count)) sv))
          ((> (field p 'count) 0)
           (msgn (N_ "{n} file or folder at {service} is not encrypted"
                     "{n} files and folders at {service} are not encrypted")
                 (field p 'count) (list 'n (field p 'count)) sv))
          (else (msg (G_ "Everything at {service} is in the encrypted folder") sv)))))

(define (plain-verdict p)
  (cond ((not p) 'advice)
        ((= (field p 'status) 1) 'unknown)
        ((and (= (field p 'status) 0) (> (field p 'count) 0)) 'warning)
        (else 'ok)))

(define (plain-subtitle f p items units)
  (cond ((not p)
         (msg (G_ "Only the private disk is set up · to find out, the program must ask the service over the network, which it does only when you ask")))
        ((= (field p 'status) 2)
         (msg (G_ "Files that are not encrypted cannot be told apart from here")))
        ((= (field p 'status) 1)
         (msg (G_ "The service did not answer, or rclone could not reach it")))
        ((= (field p 'count) 0) (msg (G_ "The provider sees only that encrypted files are there")))
        ((shareable? items units f)
         (msg (G_ "The provider can read them · move what is to be private to the private disk")))
        (else
         (msg (G_ "The provider can read them · set up the shareable disk, to share them or to move them to the private one")))))

;; Every encrypted rclone finding, numbered, with what a click found.
(define (plain-rows items units)
  (let loop ((ns (numbered items)) (out '()) (seen '()))
    (if (null? ns)
        (reverse out)
        (let* ((n (car (car ns))) (f (cdr (car ns))))
          ;; One row per remote, though both its disks may be mounted.
          (if (and (eq? (car f) 'cloud-folder) (equal? (field f 'client) "rclone")
                   (= (field f 'encrypted) 1) (not (member (field f 'name) seen)))
              (let ((p (plain-for items (field f 'name))))
                ;; Not looked for, with the shareable disk there: the files
                ;; are in sight already.
                (if (and (not p) (shareable? items units f))
                    (loop (cdr ns) out (cons (field f 'name) seen))
                    (loop (cdr ns)
                          (cons (list 'row (list 'verdict (plain-verdict p))
                                      (list 'title (plain-title f p))
                                      (list 'subtitle (plain-subtitle f p items units))
                                      (list 'fix 'plain (list 'item n)))
                                out)
                          (cons (field f 'name) seen))))
              (loop (cdr ns) out seen))))))

;; --- Secrets in cloud folders (John, 2026-11-19) -------------------------------
;;
;; A file that looks like a secret where a cloud service gets it: in a
;; folder kept on this computer (the full collection), or by its name at an
;; rclone remote outside the encrypted folder (a click). Where the provider
;; can read it, a warning; where that is unclear, a warning that says so; a
;; file encrypted with its own password (KeePass, pass, the keyrings) a
;; recommendation to move it to the private disk, since it holds only as
;; well as its password and whoever has it can try passwords against it.

(define own-password '("keepass" "pass" "gnome-keyring" "kwallet"))

(define secret-kinds
  (list (cons "openssh-private-key" (G_ "SSH private key"))
        (cons "ssh-key-name"        (G_ "Probably an SSH private key, by its name"))
        (cons "pem-private-key"     (G_ "Private key"))
        (cons "key-file-name"       (G_ "Probably a key, by its name"))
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

;; readable, unclear or encrypted, from what is known of the service.
(define (secret-reach f)
  (let ((kind (list-ref (service-of (field f 'service)) 2)))
    (cond ((eq? kind 'yes) 'encrypted)
          ((eq? kind 'no) 'readable)
          (else 'unclear))))

(define (own-password? f) (member (field f 'reason) own-password))

(define (secret-verdict f)
  (cond ((eq? (secret-reach f) 'encrypted) #f)
        ((own-password? f) 'advice)
        (else 'warning)))

(define (secret-title f)
  (if (equal? (field f 'remote) "")
      (list 'text (field f 'path))
      (msg (G_ "{service}: {path}") (list 'service (service-name f))
           (list 'path (list 'text (field f 'path))))))

(define (secret-subtitle f)
  (msg (G_ "{kind} · {why}")
       (list 'kind (secret-kind (field f 'reason)))
       (list 'why (cond ((own-password? f)
                         (msg (G_ "encrypted with its own password; move it to the private disk")))
                        ((eq? (secret-reach f) 'readable) (msg (G_ "the provider can read it")))
                        (else (msg (G_ "whether the provider can read it is not clear")))))))

(define (secret-fix f)
  (cond ((own-password? f) 'secret-own)
        ((eq? (secret-reach f) 'readable) 'secret-readable)
        (else 'secret-unclear)))

(define (secret-rows items)
  (let loop ((ns (numbered items)) (out '()))
    (if (null? ns)
        (reverse out)
        (let* ((n (car (car ns))) (f (cdr (car ns))))
          (if (and (eq? (car f) 'cloud-secret) (secret-verdict f))
              (loop (cdr ns)
                    (cons (list 'row (list 'verdict (secret-verdict f))
                                (list 'title (secret-title f))
                                (list 'subtitle (secret-subtitle f))
                                (list 'fix (secret-fix f) (list 'item n)))
                          out))
              (loop (cdr ns) out))))))

(define (names-for items remote)
  (cond ((null? items) #f)
        ((and (eq? (car (car items)) 'cloud-names) (equal? (field (car items) 'remote) remote))
         (car items))
        (else (names-for (cdr items) remote))))

;; Each rclone remote: whether its names were looked at, on a click.
;; Whether an rclone finding before position n has the same remote: one
;; row per remote, though both its disks may be mounted.
(define (earlier-same? items n name)
  (let loop ((ns (numbered items)))
    (cond ((null? ns) #f)
          ((>= (car (car ns)) n) #f)
          ((and (eq? (car (cdr (car ns))) 'cloud-folder)
                (equal? (field (cdr (car ns)) 'client) "rclone")
                (equal? (field (cdr (car ns)) 'name) name))
           #t)
          (else (loop (cdr ns))))))

(define (names-rows items)
  (let loop ((ns (numbered items)) (out '()))
    (if (null? ns)
        (reverse out)
        (let* ((n (car (car ns))) (f (cdr (car ns))))
          (if (and (eq? (car f) 'cloud-folder) (equal? (field f 'client) "rclone")
                   (not (earlier-same? items n (field f 'name))))
              (let* ((l (names-for items (field f 'name)))
                     (sv (list 'service (service-name f)))
                     (row (lambda (verdict title subtitle)
                            (list 'row (list 'verdict verdict) (list 'title title)
                                  (list 'subtitle subtitle) (list 'fix 'names (list 'item n))))))
                (loop (cdr ns)
                      (cons (cond ((not l)
                                   (row 'advice (msg (G_ "Names at {service} are not looked at for secrets") sv)
                                        (msg (G_ "To find out, the program must ask the service over the network, which it does only when you ask"))))
                                  ((= (field l 'status) 1)
                                   (row 'unknown (msg (G_ "Whether names at {service} look like secrets could not be found out") sv)
                                        (msg (G_ "The service did not answer, or rclone could not reach it"))))
                                  ((= (field l 'truncated) 1)
                                   (row (if (> (field l 'found) 0) 'warning 'unknown)
                                        (msgn (N_ "{n} name at {service} looks like a secret"
                                                  "{n} names at {service} look like secrets")
                                              (field l 'found) (list 'n (field l 'found)) sv)
                                        (msg (G_ "The look stopped after {n} names, so not all were seen") (list 'n (field l 'looked)))))
                                  ((> (field l 'found) 0)
                                   (row 'warning
                                        (msgn (N_ "{n} name at {service} looks like a secret"
                                                  "{n} names at {service} look like secrets")
                                              (field l 'found) (list 'n (field l 'found)) sv)
                                        (msgn (N_ "Of {n} name looked at, outside the encrypted folder"
                                                  "Of {n} names looked at, outside the encrypted folder")
                                              (field l 'looked) (list 'n (field l 'looked)))))
                                  (else
                                   (row 'ok (msg (G_ "No names at {service} look like secrets") sv)
                                        (msgn (N_ "{n} name looked at, outside the encrypted folder"
                                                  "{n} names looked at, outside the encrypted folder")
                                              (field l 'looked) (list 'n (field l 'looked))))))
                            out)))
              (loop (cdr ns) out))))))

;; --- The report -----------------------------------------------------------------

(define (report input)
  (let* ((items (section-of input 'collection))
         (found (keep (lambda (i) (eq? (car i) 'cloud-folder)) items))
         (end (first-with 'cloud-end items))
         (warned (keep (lambda (f) (eq? (verdict-of f) 'warning)) found))
         (units (keep (lambda (i) (eq? (car i) 'cloud-unit)) items))
         ;; Not mounted while switched on is a warning; switched off is the
         ;; user's own choice, and is only said (John, 2026-11-20).
         (unmounted (keep (lambda (u) (and (= (field u 'mounted) 0) (= (field u 'enabled) 1))) units))
         (no-login (not-at-login found units))
         (plain (plain-rows items units))
         (plain-warned (keep (lambda (r) (eq? (cadr (assq 'verdict (cdr r))) 'warning)) plain))
         (secrets (keep (lambda (i) (and (eq? (car i) 'cloud-secret) (secret-verdict i))) items))
         (readable (keep (lambda (f) (and (eq? (secret-verdict f) 'warning)
                                          (eq? (secret-reach f) 'readable)))
                         secrets))
         (unclear (keep (lambda (f) (and (eq? (secret-verdict f) 'warning)
                                         (eq? (secret-reach f) 'unclear)))
                        secrets))
         (scan (first-with 'cloud-secret-scan items))
         (names (names-rows items))
         (local-folders (keep (lambda (f) (and (memv (field f 'how) '(0 1))
                                               (not (equal? (field f 'path) ""))))
                              found))
         (ns (+ (length readable) (length unclear)))
         (login-warned (keep (lambda (f) (not (eq? (list-ref (client-of (field f 'client)) 5) 'local)))
                             found))
         (with-folder (keep (lambda (f) (and (not (equal? (field f 'path) ""))
                                             (memv (field f 'how) '(0 3))))
                            found))
         (scattered (keep (lambda (f) (= (field f 'gathered) 0)) with-folder))
         (n (length found))
         (nw (length warned)))
    (if (not end)
        (list (list 'report (list 'verdict 'unknown)
                    (list 'title (msg (G_ "Cloud services could not be looked for")))
                    (list 'description (msg (G_ "Nothing is known about the cloud services on this computer.")))))
        (append
         (list (list 'report
                     (list 'verdict (if (> (+ nw (length unmounted) (length plain-warned) ns) 0) 'warning 'ok))
                     (list 'title
                           (cond ((> (length login-warned) 0)
                                  (msgn (N_ "{n} cloud program logs in in a way that is not documented"
                                            "{n} cloud programs log in in a way that is not documented")
                                        (length login-warned) (list 'n (length login-warned))))
                                 ((> nw 0)
                                  (msgn (N_ "{n} cloud service where the provider can read your files"
                                            "{n} cloud services where the provider can read your files")
                                        nw (list 'n nw)))
                                 ((= n 0) (msg (G_ "No cloud services found")))
                                 (else (msgn (N_ "{n} cloud service found" "{n} cloud services found")
                                             n (list 'n n)))))
                     (list 'description
                           (msg (G_ "What is in a cloud folder leaves the computer and is kept by someone else. Best is when it is encrypted before it leaves, so the provider cannot read it, under a law that protects privacy, with a program whose source code is open and that the system keeps up to date.")))))
         ;; Home: each warning, as a summary of why; recommendations stay
         ;; off Home.
         (map (lambda (u)
                (home 'warning
                      (msg (G_ "{path} is not mounted") (list 'path (field u 'path)))
                      (msg (G_ "What is put there now stays on this computer, unencrypted"))))
              unmounted)
         (map (lambda (r)
                (home 'warning (cadr (assq 'title (cdr r)))
                      (msg (G_ "The provider can read them"))))
              plain-warned)
         (if (> (length readable) 0)
             (list (home 'warning
                         (msgn (N_ "{n} secret in a cloud folder the provider can read"
                                   "{n} secrets in cloud folders the provider can read")
                               (length readable) (list 'n (length readable)))
                         (msg (G_ "Move them out, or to the private disk"))))
             '())
         (if (> (length unclear) 0)
             (list (home 'warning
                         (msgn (N_ "{n} secret in a cloud folder where it is unclear who can read it"
                                   "{n} secrets in cloud folders where it is unclear who can read them")
                               (length unclear) (list 'n (length unclear)))
                         (msg (G_ "Find out whether the folder is encrypted before it leaves"))))
             '())
         (if (> nw 0)
             (map (lambda (f)
                    (home 'warning (title-of f)
                          (if (eq? (list-ref (client-of (field f 'client)) 5) 'local)
                              (msg (G_ "The provider can read what is sent there"))
                              (msg (G_ "Where its login is made, and who keeps it, is not documented")))))
                  warned)
             (if (> (+ (length unmounted) (length plain-warned) ns) 0)
                 '()
                 (list (home 'ok
                         (if (= n 0)
                             (msg (G_ "No cloud services found"))
                             (msgn (N_ "{n} cloud service found" "{n} cloud services found")
                                   n (list 'n n)))
                         (msg (G_ "Nothing needs attention"))))))
         ;; What the report rests on, said before the first group, with the
         ;; one link to the wiki, whose page leads to each group's rules
         ;; (John, 2026-11-20).
         (list (list 'note (msg (G_ "The program looks for known programs, in places it knows of, typically where they keep their settings and folders. A program it does not know, or one set up in an unusual way, is not found. A report with nothing found only means that the program found nothing; a cloud storage program may still be there."))
                     (list 'more "Cloud-Services")))
         (if (> n 0)
             (cons (list 'section (list 'title (msg (G_ "Cloud Services on This Computer")))
                         (list 'description (msg (G_ "Programs that keep a copy of your files in a cloud service, and what is known about each."))))
                   (map row-of found))
             '())
;; Mounted at each login: each unit, and whether it is in place, and each
         ;; service rclone reaches that nothing mounts at login.
         (if (> (+ (length units) (length no-login)) 0)
             (cons (list 'section (list 'title (msg (G_ "Mounted at Login")))
                         (list 'description (msg (G_ "Services that mount a cloud folder each time you log in."))))
                   (append
                   ;; Each row leads to its unit's page, which switches it on or
                   ;; off (John, 2026-11-20).
                   (map (lambda (e)
                          (let* ((u (cdr e))
                                 (path (list 'path (field u 'path)))
                                 (fix (list 'fix 'unit (list 'item (car e)))))
                            (cond ((and (= (field u 'mounted) 0) (= (field u 'enabled) 0))
                                   (list 'row (list 'verdict 'ok)
                                         (list 'title (msg (G_ "{path} is switched off") path))
                                         (list 'subtitle (msg (G_ "Its service {file} does not mount it at login") (list 'file (field u 'file))))
                                         fix))
                                  ((= (field u 'mounted) 0)
                                   (list 'row (list 'verdict 'warning)
                                         (list 'title (msg (G_ "{path} is not mounted") path))
                                         (list 'subtitle (msg (G_ "Until it is, what is put there stays on this computer, unencrypted. Its service is {file}.") (list 'file (field u 'file))))
                                         fix))
                                  ((= (field u 'enabled) 0)
                                   (list 'row (list 'verdict 'advice)
                                         (list 'title (msg (G_ "{path} is mounted, but not at the next login") path))
                                         (list 'subtitle (msg (G_ "Its service {file} is not switched on") (list 'file (field u 'file))))
                                         fix))
                                  (else
                                   (list 'row (list 'verdict 'ok)
                                         (list 'title (msg (G_ "{path} is mounted at each login") path))
                                         (list 'subtitle (msg (G_ "Mounted by the service {file}") (list 'file (field u 'file))))
                                         fix)))))
                        (keep (lambda (e) (eq? (car (cdr e)) 'cloud-unit)) (numbered items)))
                   (map (lambda (f)
                          (list 'row (list 'verdict 'advice)
                                (list 'title (msg (G_ "Nothing mounts {service} at login")
                                                  (list 'service (list 'text (list-ref (service-of (field f 'service)) 1)))))
                                (list 'subtitle
                                      (if (member (field f 'service) setup-services)
                                          (msg (G_ "rclone reaches it as {name}. Mounted by hand, the folder is empty after each login until it is mounted again, and what is put there meanwhile stays on this computer. Set Up With rclone can make a service that mounts it at each login.")
                                               (list 'name (field f 'name)))
                                          (msg (G_ "rclone reaches it as {name}. Mounted by hand, the folder is empty after each login until it is mounted again, and what is put there meanwhile stays on this computer.")
                                               (list 'name (field f 'name)))))))
                        no-login)))
             '())
         ;; Files outside the encrypted folder, looked for on a click.
         (if (> (length plain) 0)
             (cons (list 'section (list 'title (msg (G_ "Files Not Encrypted")))
                         (list 'description (msg (G_ "Files at a service outside its encrypted folder, which the provider can read. To find them, the program must ask the service over the network, which it does only when you ask, on the service's page."))))
                   plain)
             '())
         ;; Secrets where a cloud service gets them.
         (let ((rows (append (secret-rows items) names)))
           (if (or (> (length rows) 0) scan)
               (cons (list 'section (list 'title (msg (G_ "Secrets in Cloud Folders")))
                           (list 'description (msg (G_ "Files that look like secrets, such as keys and stored logins, where a cloud service gets them. The program searches the cloud folders on this computer; at a service rclone connects to, it looks only at the names, and only when you ask."))))
                     (if (and scan (= (length (secret-rows items)) 0))
                         (cons (list 'row (list 'verdict 'ok)
                                     (list 'title (msg (G_ "No secrets found in the cloud folders on this computer")))
                                     (list 'subtitle (msgn (N_ "{n} folder searched" "{n} folders searched")
                                                           (field scan 'folders) (list 'n (field scan 'folders)))))
                               rows)
                         rows))
               '()))
         (if (and (not scan) (> (length local-folders) 0))
             (list (list 'note (msg (G_ "The cloud folders on this computer are searched for secrets in the full report, and on Home at the Thorough level."))))
             '())
         (if (and scan (= (field scan 'truncated) 1))
             (list (list 'note (msg (G_ "The search for secrets stopped at its limit in a large cloud folder, so not every file was looked at."))))
             '())
         (if (and scan (= (field scan 'more) 1))
             (list (list 'note (msg (G_ "Only the first secrets found are listed; there are more."))))
             '())
         (if (> (length (keep (lambda (f) (= (field f 'by-name) 1)) secrets)) 0)
             (list (list 'note (msg (G_ "A file known by its name alone may not be what its name says: an id_ed25519 may be empty, and a .pem may hold only a certificate. Only its content can tell."))))
             '())
         ;; Gathering them: one place to see what leaves the computer.
         (if (or (> (length scattered) 0) (> (field end 'gatherings) 1))
             (list (list 'section (list 'title (msg (G_ "Where the Cloud Folders Are")))
                         (list 'description (msg (G_ "Cloud folders gathered under one folder, such as ~/Cloud, give one place to see what leaves the computer."))))
                   (if (> (field end 'gatherings) 1)
                       (list 'row (list 'verdict 'advice)
                             (list 'title (msgn (N_ "{n} folder for gathering cloud folders"
                                                    "{n} folders for gathering cloud folders")
                                                (field end 'gatherings) (list 'n (field end 'gatherings))))
                             (list 'subtitle (msg (G_ "One is enough; the others make it unclear where they belong"))))
                       (list 'row (list 'verdict 'advice)
                             (list 'title (msgn (N_ "{n} cloud folder is not gathered with the others"
                                                    "{n} cloud folders are not gathered with the others")
                                                (length scattered) (list 'n (length scattered))))
                             (list 'subtitle (msg (G_ "Move each in its own program's settings, never in the file manager"))))))
             '())
         (if (> (length with-folder) 0)
             (list (list 'note (msg (G_ "A cloud folder is moved in its own program's settings. Moved in the file manager, the program may take your files as deleted, and delete them from the service and every computer that syncs it."))))
             '())
         ;; What rclone's encryption leaves in sight: privacy, not deniability.
         (if (> (length (keep (lambda (f) (= (field f 'encrypted) 1)) found)) 0)
             (list (list 'note (msg (G_ "Encryption with rclone keeps what is in the files, and what they are called, private. The service still sees how large each file is, when it was changed and uploaded, and how many files and folders there are. It also sees that they are encrypted: it keeps them private, but does not hide that they are there."))))
             '())
         (if (= (field end 'rclone-unreadable) 1)
             (list (list 'note (msg (G_ "rclone's settings are encrypted, so its setups were not read."))))
             '())
         (if (= (field end 'more) 1)
             (list (list 'note (msg (G_ "There were more than could be listed."))))
             '())))))
