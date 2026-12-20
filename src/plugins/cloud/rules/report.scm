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
;; whole remote. Any is a warning: the provider can read them.
;;
;; how: 0 the client's settings name the folder, 1 its default folder is
;; there, 2 installed only, 3 mounted, 4 set up without a folder of its own.
;;
;; The good practice (AGENTS.md, the cloud plugin): files encrypted before
;; they leave (zero-knowledge), a jurisdiction with strong privacy, open
;; source, and a client the system keeps up to date. A service where the
;; provider can read the files is a warning, and so is a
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
;; license (MEGA Limited Code Review Licence: for review only; the SDK is
;; BSD); pCloud's Crypto folder (paid); Tresorit (zero-knowledge, Swiss
;; Post); Nextcloud's end-to-end encryption (per folder, optional); ownCloud
;; (none of its own found); Jottacloud (its encryption not confirmed);
;; abraunegg/onedrive and rclone (the login made on the machine, the token
;; kept there); Insync (how its login is made is not documented).

;; Checked 2026-12-16 in each service's own documentation; the table and
;; its sources are on the wiki page Cloud-Services-Known. e2e: whether
;; files are encrypted end-to-end, so the service cannot read them: yes;
;; no; folder, paid, adp or extra (only in a folder set up for it, a paid
;; one, with Advanced Data Protection switched on, or as an extra); unknown
;; (not documented). law: the law the company is under. That the service
;; can read the files follows from e2e, and is a warning; the law is said
;; and never judged.
(define services
  ;; id              name               e2e      law
  (list (list "box"           "Box"           'no      'cloud-act)
        (list "dropbox"       "Dropbox"       'no      'cloud-act)
        (list "filen"         "Filen"         'yes     'gdpr-de)
        (list "google-drive"  "Google Drive"  'no      'cloud-act)
        (list "hidrive"       "HiDrive"       'extra   'gdpr-de)
        (list "huawei-drive"  "Huawei Drive"  'unknown 'china)
        (list "icloud-drive"  "iCloud Drive"  'adp     'cloud-act)
        (list "internxt"      "Internxt"      'yes     'gdpr-es)
        (list "jottacloud"    "Jottacloud"    'no      'gdpr-no)
        (list "kdrive"        "kDrive"        'unknown 'nfadp)
        (list "koofr"         "Koofr"         'folder  'gdpr-si)
        (list "mail-ru-cloud" "Mail.ru Cloud" 'unknown 'russia)
        (list "mega"          "MEGA"          'yes     'nz)
        (list "nextcloud"     "Nextcloud"     'folder  'server)
        (list "onedrive"      "OneDrive"      'no      'cloud-act)
        (list "owncloud"      "ownCloud"      'unknown 'server)
        (list "pcloud"        "pCloud"        'paid    'nfadp)
        (list "proton-drive"  "Proton Drive"  'yes     'nfadp)
        (list "tresorit"      "Tresorit"      'yes     'nfadp)
        (list "webdav"        "WebDAV"        'unknown 'server)
        (list "yandex-disk"   "Yandex Disk"   'unknown 'russia)))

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

(define (law-text law)
  (case law
    ((cloud-act) (msg (G_ "CLOUD Act (USA)")))
    ((gdpr-de) (msg (G_ "GDPR (Germany)")))
    ((gdpr-es) (msg (G_ "GDPR (Spain)")))
    ((gdpr-no) (msg (G_ "GDPR (Norway)")))
    ((gdpr-si) (msg (G_ "GDPR (Slovenia)")))
    ((nfadp) (msg (G_ "nFADP (Switzerland)")))
    ((nz) (msg (G_ "Privacy Act (New Zealand)")))
    ((russia) (msg (G_ "Russian law")))
    ((china) (msg (G_ "a company in China")))
    ((server) (msg (G_ "the law where its server is")))
    (else (msg (G_ "under a law not known")))))

;; How the service encrypts, as its own documentation says.
(define (e2e-text e2e)
  (case e2e
    ((yes) (msg (G_ "encrypted end-to-end")))
    ((no) (msg (G_ "not encrypted end-to-end")))
    ((folder) (msg (G_ "end-to-end only in a folder set up for it")))
    ((paid) (msg (G_ "end-to-end only in a paid folder")))
    ((adp) (msg (G_ "end-to-end only with Advanced Data Protection")))
    ((extra) (msg (G_ "end-to-end only as an extra")))
    (else (msg (G_ "end-to-end not documented")))))

;; What follows from it: the service can read the files.
(define (reads-warning name e2e)
  (let ((sv (list 'service (list 'text name))))
    (case e2e
      ((yes) #f)
      ((no) (msg (G_ "{service} can read the files") sv))
      ((unknown) (msg (G_ "Whether {service} can read the files is not known") sv))
      (else (msg (G_ "{service} can read files outside its end-to-end encryption") sv)))))

;; Encrypted by rclone: what is mounted is the crypt remote (the private
;; disk), or, for a setup not mounted, a crypt remote is over it. The
;; remote mounted itself (the shareable disk) is not, whatever is over it:
;; each disk is judged for itself.
(define (rclone-encrypted? f)
  (let ((disk (field f 'disk)))
    (or (equal? disk "private")
        (and (equal? disk "") (= (field f 'encrypted) 1)))))


(define (where-text f)
  (let ((path (list 'path (field f 'path))))
    (case (field f 'how)
      ((0) (msg (G_ "{path}") path))
      ((1) (msg (G_ "Probably {path}, its usual folder") path))
      ((3) (msg (G_ "Mounted at {path}") path))
      ((4) (msg (G_ "Set up as {name}, without a folder of its own") (list 'name (field f 'name))))
      (else (msg (G_ "Installed; where its folder is cannot be seen"))))))

;; --- Judging one finding ------------------------------------------------------

(define (encrypted? f e2e)
  (or (rclone-encrypted? f) (eq? e2e 'yes)))

;; Warning: the service can read it (not end-to-end, nor encrypted by
;; rclone), or the client's login is made elsewhere; a client the system
;; does not keep up to date is a recommendation.
(define (verdict-of f)
  (let* ((s (service-of (field f 'service)))
         (c (client-of (field f 'client)))
         (login (list-ref c 5))
         (upkeep (list-ref c 4)))
    (cond ((not (eq? login 'local)) 'warning)
          ((not (encrypted? f (list-ref s 2))) 'warning)
          ((eq? upkeep 'appimage) 'advice)
          (else 'ok))))

;; A client's group: the service's own program by the service's name,
;; another program as the service through it.
(define (group-title f)
  (let* ((s (service-of (field f 'service)))
         (c (client-of (field f 'client))))
    (if (list-ref c 2)
        (list 'text (list-ref s 1))
        (msg (G_ "{service} through {client}") (list 'service (list 'text (list-ref s 1)))
             (list 'client (list 'text (list-ref c 1)))))))

;; What is known of the service, for the group's description and Home.
(define (service-facts f)
  (let* ((s (service-of (field f 'service)))
         (c (client-of (field f 'client))))
    (cond ((not (eq? (list-ref c 5) 'local))
           (msg (G_ "{law} · {encryption} · where its login is made is not documented")
                (list 'law (law-text (list-ref s 3))) (list 'encryption (e2e-text (list-ref s 2)))))
          ((eq? (list-ref c 4) 'appimage)
           (msg (G_ "{law} · {encryption} · its program is not kept up to date by the system")
                (list 'law (law-text (list-ref s 3))) (list 'encryption (e2e-text (list-ref s 2)))))
          (else
           (msg (G_ "{law} · {encryption}")
                (list 'law (law-text (list-ref s 3))) (list 'encryption (e2e-text (list-ref s 2))))))))

;; A folder's row: where it is, and whether a copy is kept here (synced)
;; or fetched as it is used (mounted).
;; A folder's display name, the row's title: the user's own (label), else
;; the folder's own name, as the file manager shows a mount. Its path
;; comes first in the subtitle.
(define (base-name path)
  (let loop ((i (- (string-length path) 1)))
    (cond ((< i 0) path)
          ((char=? (string-ref path i) #\/)
           (if (= i (- (string-length path) 1)) path (substring path (+ i 1) (string-length path))))
          (else (loop (- i 1))))))

(define (shown-title f)
  (let ((label (field f 'label)))
    (list 'text (if (and (string? label) (not (equal? label ""))) label (base-name (field f 'path))))))

(define (folder-row f)
  (let ((path (field f 'path)) (how (field f 'how)))
    (cond ((or (equal? path "") (memv how '(2 4)))
           (list 'row (list 'verdict 'ok) (list 'title (msg (G_ "No folder found")))
                 (list 'subtitle (where-text f))))
          ((= how 3)
           (list 'row (list 'verdict 'ok) (list 'title (shown-title f))
                 (list 'subtitle (list 'join (list 'text path) (msg (G_ "mounted folder · its files are fetched as they are used"))))))
          ((= how 1)
           (list 'row (list 'verdict 'ok) (list 'title (shown-title f))
                 (list 'subtitle (list 'join (list 'text path) (msg (G_ "synced folder · probably, its usual folder"))))))
          (else
           (list 'row (list 'verdict 'ok) (list 'title (shown-title f))
                 (list 'subtitle (list 'join (list 'text path) (msg (G_ "synced folder · a copy of its files is kept here")))))))))

;; Insertion by a key, for the groups in alphabetical order.
(define (insert-by key x xs)
  (cond ((null? xs) (list x))
        ((string-ci<? (key x) (key (car xs))) (cons x xs))
        (else (cons (car xs) (insert-by key x (cdr xs))))))
(define (sort-by key xs)
  (let loop ((xs xs) (out '()))
    (if (null? xs) out (loop (cdr xs) (insert-by key (car xs) out)))))

;; One group per client found, the service's facts in its description (and
;; on Home), the warning that follows from them the group's own, never
;; said on each row; its rows its folders.
(define (client-groups found)
  (let* ((others (keep (lambda (f) (not (equal? (field f 'client) "rclone"))) found))
         (keys (let loop ((fs others) (out '()))
                 (cond ((null? fs) (reverse out))
                       ((member (cons (field (car fs) 'client) (field (car fs) 'service)) out)
                        (loop (cdr fs) out))
                       (else (loop (cdr fs) (cons (cons (field (car fs) 'client) (field (car fs) 'service)) out))))))
         (name-of (lambda (k) (string-append (list-ref (service-of (cdr k)) 1) " " (list-ref (client-of (car k)) 1)))))
    (let loop ((ks (sort-by name-of keys)) (out '()))
      (if (null? ks)
          out
          (let* ((k (car ks))
                 (fs (keep (lambda (f) (and (equal? (field f 'client) (car k)) (equal? (field f 'service) (cdr k))))
                           others))
                 (f (car fs))
                 (s (service-of (cdr k)))
                 (c (client-of (car k)))
                 (warning (cond ((not (eq? (list-ref c 5) 'local))
                                 (msg (G_ "Where {client}'s login is made is not documented")
                                      (list 'client (list 'text (list-ref c 1)))))
                                (else (reads-warning (list-ref s 1) (list-ref s 2)))))
                 (head (append (list 'section (list 'title (group-title f))
                                     (list 'more "Cloud-Services-Known")
                                     (list 'description (service-facts f))
                                     (list 'summary (service-facts f)))
                               (if warning (list (list 'warning warning)) '()))))
            (loop (cdr ks) (append out (list head) (map folder-row fs))))))))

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
           (msg (G_ "Whether {service} has unencrypted files could not be determined") sv))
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

;; --- Secrets in cloud folders -------------------------------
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
  (let* ((all (keep (lambda (i) (and (eq? (car i) 'cloud-secret) (secret-verdict i))) items))
         (count (lambda (fix) (length (keep (lambda (f) (eq? (secret-fix f) fix)) all))))
         ;; Home says how many of each, the same words on
         ;; every row of a kind, said once.
         (short (lambda (f)
                  (let ((fix (secret-fix f)))
                    (cond ((eq? fix 'secret-readable)
                           (msgn (N_ "{n} secret in a cloud folder the provider can read"
                                     "{n} secrets in cloud folders the provider can read")
                                 (count fix) (list 'n (count fix))))
                          ((eq? fix 'secret-unclear)
                           (msgn (N_ "{n} secret in a cloud folder where it is unclear who can read it"
                                     "{n} secrets in cloud folders where it is unclear who can read them")
                                 (count fix) (list 'n (count fix))))
                          (else
                           (msgn (N_ "{n} password file could go on the private disk"
                                     "{n} password files could go on the private disk")
                                 (count fix) (list 'n (count fix)))))))))
  (let loop ((ns (numbered items)) (out '()))
    (if (null? ns)
        (reverse out)
        (let* ((n (car (car ns))) (f (cdr (car ns))))
          (if (and (eq? (car f) 'cloud-secret) (secret-verdict f))
              (loop (cdr ns)
                    (cons (list 'row (list 'verdict (secret-verdict f))
                                (list 'title (secret-title f))
                                (list 'subtitle (secret-subtitle f))
                                (list 'fix (secret-fix f) (list 'item n))
                                (list 'short (short f)))
                          out))
              (loop (cdr ns) out)))))))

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
                                   (row 'unknown (msg (G_ "Whether names at {service} look like secrets could not be determined") sv)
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

;; --- rclone's group ---------------------------------------------------------------

;; What a folder rclone mounts holds, by the service behind it: encrypted
;; by rclone, or the service's own facts.
(define (rclone-facts f)
  (let ((s (service-of (field f 'service))))
    (if (rclone-encrypted? f)
        (msg (G_ "{service}: encrypted by rclone before it leaves · {law}")
             (list 'service (list 'text (list-ref s 1))) (list 'law (law-text (list-ref s 3))))
        (msg (G_ "{service}: {law} · {encryption}")
             (list 'service (list 'text (list-ref s 1))) (list 'law (law-text (list-ref s 3)))
             (list 'encryption (e2e-text (list-ref s 2)))))))

(define (rclone-for-path found path)
  (let loop ((fs found))
    (cond ((null? fs) #f)
          ((and (equal? (field (car fs) 'client) "rclone") (equal? (field (car fs) 'path) path)) (car fs))
          (else (loop (cdr fs))))))

;; A unit's row: whether it mounts at login and is mounted now, and what the
;; folder holds. Not mounted while switched on is a warning (what is put
;; there stays here, unencrypted); so is a service that can read it.
(define (unit-row n u found)
  (let* ((f (rclone-for-path found (field u 'path)))
         (facts (if f (list (rclone-facts f)) '()))
         (reads (and f (not (encrypted? f (list-ref (service-of (field f 'service)) 2)))
                     (reads-warning (list-ref (service-of (field f 'service)) 1)
                                    (list-ref (service-of (field f 'service)) 2))))
         (title (shown-title u))
         (path (list 'text (field u 'path)))
         ;; Selected in the group, never a chevron: its last row mounts
         ;; or unmounts it, and opens Mount at Each Login.
         (fix (list 'item n)))
    (cond ((and (= (field u 'mounted) 0) (= (field u 'enabled) 1))
           (list 'row (list 'verdict 'warning) (list 'title title)
                 (list 'subtitle (cons 'join (cons path (cons (msg (G_ "not mounted, though set to be at login: what is put there now stays here, unencrypted")) facts))))
                 fix (list 'short (msg (G_ "{path} is not mounted") (list 'path (cadr title))))))
          ((= (field u 'enabled) 0)
           (list 'row (list 'verdict (if (= (field u 'mounted) 1) 'advice 'ok)) (list 'title title)
                 (list 'subtitle (cons 'join (cons path (cons (if (= (field u 'mounted) 1)
                                                                  (msg (G_ "mounted folder · mounted now, but not at the next login"))
                                                                  (msg (G_ "mounted folder · switched off")))
                                                              facts))))
                 fix))
          (reads
           (list 'row (list 'verdict 'warning) (list 'title title)
                 (list 'subtitle (cons 'join (cons path (cons (msg (G_ "mounted folder · mounted at each login")) facts))))
                 fix (list 'short reads)))
          (else
           (list 'row (list 'verdict 'ok) (list 'title title)
                 (list 'subtitle (cons 'join (cons path (cons (msg (G_ "mounted folder · mounted at each login")) facts))))
                 fix)))))

;; rclone's group, always there: the folders it mounts, and the services it
;; reaches with nothing mounting them at login. Its chevron sets up a
;; service with rclone.
(define (rclone-group items found units end)
  (let* ((unit-rows (map (lambda (e) (unit-row (car e) (cdr e) found))
                         (keep (lambda (e) (eq? (car (cdr e)) 'cloud-unit)) (numbered items))))
         (no-login (not-at-login found units))
         (index-of (lambda (x) (let loop ((es (numbered items)))
                                 (cond ((null? es) #f)
                                       ((eq? (cdr (car es)) x) (car (car es)))
                                       (else (loop (cdr es)))))))
         (other-rows
          (map (lambda (f)
                 (list 'row (list 'verdict 'advice) (list 'item (index-of f))
                       (list 'title (if (equal? (field f 'path) "")
                                        (list 'text (string-append (field f 'name) ":"))
                                        (shown-title f)))
                       (list 'subtitle (if (equal? (field f 'path) "")
                                           (list 'join (msg (G_ "Set up, not mounted")) (rclone-facts f))
                                           (list 'join (list 'text (field f 'path))
                                                 (msg (G_ "mounted folder · mounted by hand: after each login it is empty until it is mounted again"))
                                                 (rclone-facts f))))))
               no-login))
         (extra (append
                 (if (= (field end 'rclone-unreadable) 1)
                     (list (list 'row (list 'verdict 'unknown)
                                 (list 'title (msg (G_ "rclone's settings are encrypted")))
                                 (list 'subtitle (msg (G_ "So which services rclone reaches is not known")))))
                     '())
                 (if (= (field end 'more) 1)
                     (list (list 'row (list 'verdict 'unknown)
                                 (list 'title (msg (G_ "There are more than are listed")))
                                 (list 'subtitle (msg (G_ "The program lists a limited number")))))
                     '())))
         (rows (append unit-rows other-rows extra))
         (end-at (let loop ((es (numbered items)))
                   (cond ((null? es) 0)
                         ((eq? (car (cdr (car es))) 'cloud-end) (car (car es)))
                         (else (loop (cdr es)))))))
    (cons (list 'section (list 'title (msg (G_ "Mounted by rclone")))
                (list 'more "Cloud-Services-Set-Up-With-rclone")
                (list 'description (msg (G_ "Cloud services reached with rclone, which can encrypt what it sends before it leaves.")))
                (list 'fix 'rclone (list 'item end-at))
                ;; Changed in the group itself: a row is selected, the last
                ;; row adds a service or acts on the selected one.
                (list 'edit 'rclone))
          (if (null? rows)
              (list (list 'row (list 'verdict 'ok) (list 'title (msg (G_ "No cloud service set up with rclone")))
                          (list 'subtitle (msg (G_ "Set one up with the plus sign below")))))
              rows))))

;; --- The report -----------------------------------------------------------------

;; The same on every report, an empty one too; why it is empty is its lead.
(define what-it-does
  (msg (G_ "The program looks for the cloud programs it knows, and says who can read what they send away.")))

(define (report input)
  (let* ((items (section-of input 'collection))
         (found (keep (lambda (i) (eq? (car i) 'cloud-folder)) items))
         (end (first-with 'cloud-end items))
         (warned (keep (lambda (f) (eq? (verdict-of f) 'warning)) found))
         (units (keep (lambda (i) (eq? (car i) 'cloud-unit)) items))
         ;; Not mounted while switched on is a warning; switched off is the
         ;; user's own choice, and is only said.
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
                    (list 'description what-it-does)
                  (list 'lead (msg (G_ "Nothing is known about the cloud services on this computer.")))))
        (append
         (list (list 'report
                     (list 'verdict (if (> (+ nw (length unmounted) (length plain-warned) ns) 0) 'warning 'ok))
                     (list 'title
                           (cond ((> (length login-warned) 0)
                                  (msgn (N_ "{n} cloud program uses a login that is not documented"
                                            "{n} cloud programs use a login that is not documented")
                                        (length login-warned) (list 'n (length login-warned))))
                                 ((> nw 0)
                                  (msgn (N_ "{n} cloud service where the provider can read your files"
                                            "{n} cloud services where the provider can read your files")
                                        nw (list 'n nw)))
                                 ((= n 0) (msg (G_ "No cloud services found")))
                                 (else (msgn (N_ "{n} cloud service found" "{n} cloud services found")
                                             n (list 'n n)))))
                     (list 'description
                           what-it-does)
                     (list 'lead (msg (G_ "One group for each cloud program found, then the folders rclone [[mounts|Glossary#mounted-folder]], and last what was found in the folders.")))))
         ;; Home has a row per group, made from the groups below.
         ;; What the report rests on, said before the first group, with the
         ;; one link to the wiki, whose page leads to each group's rules.
         (list (list 'note (msg (G_ "A cloud service keeps your files on someone else's computers. That is practical, but whoever runs the service may be able to read them, unless they are encrypted before they leave."))
                     (list 'more "Cloud-Services")))
         ;; A group per client found, in alphabetical order; then rclone's,
         ;; always there, since it can make any of them private.
         (client-groups found)
         (rclone-group items found units end)
         ;; Files outside the encrypted folder, looked for on a click.
         (if (> (length plain) 0)
             (cons (list 'section (list 'title (msg (G_ "Files Not Encrypted")))
                         (list 'more "Cloud-Services-Files-Not-Encrypted")
                         (list 'description (msg (G_ "Files at a service outside its encrypted folder, which the provider can read. Looked for only when you ask."))))
                   plain)
             '())
         ;; Secrets where a cloud service gets them.
         (let* ((found-rows (append (secret-rows items) names))
                (unsearched (and (not scan) (> (length local-folders) 0)))
                (truncated (and scan (= (field scan 'truncated) 1)))
                ;; What the search could not do, said in its group.
                (rows (append found-rows
                              (if (and scan (= (field scan 'more) 1))
                                  (list (list 'row (list 'verdict 'warning)
                                              (list 'title (msg (G_ "There are more secrets than are listed")))
                                              (list 'subtitle (msg (G_ "Move these, and the next search shows the rest")))
                                              (list 'short (msg (G_ "More secrets than are listed")))))
                                  '())
                              (if truncated
                                  (list (list 'row (list 'verdict 'unknown)
                                              (list 'title (msg (G_ "Not every file was looked at")))
                                              (list 'subtitle (msg (G_ "The search stopped at its limit in a large cloud folder")))))
                                  '())
                              (if unsearched
                                  (list (list 'row (list 'verdict 'advice)
                                              (list 'title (msg (G_ "The cloud folders are searched from the Thorough level")))
                                              (list 'subtitle (msgn (N_ "{n} cloud folder on this computer"
                                                                        "{n} cloud folders on this computer")
                                                                    (length local-folders) (list 'n (length local-folders))))))
                                  '()))))
           (if (or (> (length rows) 0) scan)
               (cons (list 'section (list 'title (msg (G_ "Secrets in Cloud Folders")))
                         (list 'more "A-Secret-Where-Others-Can-Fetch-It")
                           (list 'description (msg (G_ "Files that look like [[key files|Glossary#key-file]] or stored logins, where a cloud service gets them and the provider may read them."))))
                     (if (and scan (not truncated) (= (length (secret-rows items)) 0))
                         (cons (list 'row (list 'verdict 'ok)
                                     (list 'title (msg (G_ "No secrets found in the cloud folders on this computer")))
                                     (list 'subtitle (msgn (N_ "{n} folder searched" "{n} folders searched")
                                                           (field scan 'folders) (list 'n (field scan 'folders)))))
                               rows)
                         rows))
               '()))
         ;; Gathering them: one place to see what leaves the computer.
         (if (or (> (length scattered) 0) (> (field end 'gatherings) 1))
             (list (list 'section (list 'title (msg (G_ "Where the Cloud Folders Are")))
                         (list 'more "Cloud-Services-Where-the-Folders-Are")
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
         '()))))
