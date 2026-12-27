;; SPDX-License-Identifier: GPL-3.0-only
;; Private Files: the report on the collection ("gaudit-orchestrator secrets").
;;
;; Evaluated by gaudit-engine in (ice-9 sandbox): pure bindings only, no I/O.
;; The input is data, never code:
;;
;;   (input (system (host "...") (distro "...") (backend "..."))
;;          (level "quick"|"normal"|"thorough")
;;          (collection (area (index I) (path "...") (status S) (remote 0|1) (exact 0|1)) ...
;;                      (area-stats (index I) (entries N) (seconds T) (truncated 0|1) (caches C)) ...
;;                      (read-limit (bytes N))
;;                      (rechecked (count N) (when "HH:MM"))
;;                      (secret (area I) (path "...") (reason "...") (mode M) (reach R)
;;                              (owned 0|1) (exact 0|1)) ...
;;                      (look-for (index K) (text "...") (kind 0|1|2) (broad 0|1) (status 0|1|2)) ...
;;                      (secret ... (entry K)) ...         found by the user's own list
;;                      (own-list (count N) (shown M) (others A) (groups B) (show-up-to L))
;;                      (secrets (status S) (count N) (shown M) (others A)
;;                               (groups B) (truncated 0|1))))   truncated: no longer set
;;
;; Every level searches the whole home folder: quick by name only, normal
;; also reading the start of files, thorough also caches and the network
;; folders mounted in it, each an area of its own. Area 0 is the home
;; folder; a finding's path is relative to its area. status: 0 searched, 1
;; could not be searched, 2 overlaps (no longer given), 3 a network folder
;; left for Thorough, 4 on a removable disk, not searched. Findings on a network folder (remote) are
;; uncertain: modes and owners there may not say who can reach a file.
;; reach: 0 only the user, 1 the user's own private group, 2 other groups,
;; 3 every account. The result is a list of report elements; texts are
;; English msgids in the plugin's own text domain (marked G_, and N_ for a
;; singular and plural pair), with {key} placeholders the GUI fills in. A fix names an item of the collection by its position,
;; never a path: the command is built by gAudit from the collected data.

;; --- Reading the input ---------------------------------------------------

(define (field item key)
  (let ((entry (assq key (cdr item))))
    (and entry (cadr entry))))

;; A count that may be missing (a collection from before a field was
;; added): 0, so one note cannot cost the whole report.
(define (count-field item key)
  (let ((v (field item key)))
    (if (number? v) v 0)))

(define (section-of input key)
  (let ((entry (assq key (cdr input))))
    (if entry (cdr entry) '())))

;; The collection's items with their positions: ((0 . item) (1 . item) ...).
(define (numbered items)
  (let loop ((items items) (n 0) (acc '()))
    (if (null? items)
        (reverse acc)
        (loop (cdr items) (+ n 1) (cons (cons n (car items)) acc)))))

(define (keep pred lst)
  (cond ((null? lst) '())
        ((pred (car lst)) (cons (car lst) (keep pred (cdr lst))))
        (else (keep pred (cdr lst)))))

(define (first-with head items)
  (cond ((null? items) #f)
        ((eq? (car (cdar items)) head) (cdar items))
        (else (first-with head (cdr items)))))

;; --- Building the report -------------------------------------------------

(define (msg text . args) (cons 'msg (cons text args)))
;; forms: (N_ "one" "many"), so xgettext sees the pair.
(define (msgn forms n . args) (cons 'msgn (append forms (cons n args))))
;; A subtitle of several facts, joined with " · ".
(define (join . parts) (cons 'join parts))

;; What a reason id is called; unknown ids are shown as they are.
(define reasons
  (list (cons "home-writable"       (G_ "Your home folder can be changed by others"))
        (cons "tool-mode"           (G_ "Permissions that SSH or GnuPG refuse"))
        (cons "known-secret"        (G_ "Stored passwords or keys"))
        (cons "openssh-private-key" (G_ "SSH private key"))
        (cons "pem-private-key"     (G_ "Private key"))
        (cons "pgp-private-key"     (G_ "PGP private key"))
        (cons "putty-private-key"   (G_ "PuTTY private key"))
        (cons "ssh-key-name"        (G_ "Probably an SSH private key, by its name"))
        (cons "putty-key-name"      (G_ "Probably a PuTTY private key, by its name"))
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

(define (reason-text id)
  (let ((entry (assoc id reasons)))
    (if entry (msg (cdr entry)) (list 'text id))))

;; Permission bits as four octal digits, e.g. "0644".
(define (octal mode)
  (let loop ((s (number->string mode 8)))
    (if (< (string-length s) 4) (loop (string-append "0" s)) s)))

;; --- Areas --------------------------------------------------------------

(define (area-of areas index)
  (cond ((null? areas) #f)
        ((= (field (car areas) 'index) index) (car areas))
        (else (area-of (cdr areas) index))))

(define (remote? areas item)
  (let ((a (area-of areas (field item 'area))))
    (and a (= (field a 'remote) 1))))

(define (shown-path areas item)
  (let ((path (field item 'path))
        (a (area-of areas (field item 'area))))
    (cond ((and (= (field item 'area) 0) (equal? path ".")) "~")
          ((= (field item 'area) 0) (string-append "~/" path))
          (a (string-append (field a 'path) "/" path))
          (else path))))

;; --- Findings -------------------------------------------------------------

;; Secrets only the user (or their own private group) can read are fine.
(define (problem? item) (>= (field item 'reach) 2))

;; Who can read it, as the first fragment of a row of the user's list,
;; where the reaches are mixed in one group.
(define (reach-text item)
  (case (field item 'reach)
    ((3) (msg (G_ "Every account can read it")))
    ((2) (msg (G_ "Members of a group can read it")))
    (else (msg (G_ "Only you can read it")))))

(define (row areas entry)
  (let* ((n (car entry))
         (item (cdr entry))
         (far (remote? areas item))
         (bad (problem? item))
         (head (list 'row
                     (list 'verdict (cond ((and bad far) 'unknown) (bad 'warning) (else 'ok)))
                     (list 'title (list 'text (shown-path areas item)))
                     (list 'subtitle
                           (msg (if (and bad far)
                                    (G_ "{kind} · {mode} · on a network folder")
                                    (G_ "{kind} · {mode}"))
                                (list 'kind (reason-text (field item 'reason)))
                                (list 'mode (octal (field item 'mode))))))))
    (if bad
        (append head (list (list 'fix (if (and (= (field item 'area) 0)
                                               (equal? (field item 'path) "."))
                                          'close-home 'make-private)
                                 (list 'item n))))
        head)))

;; --- Findings that are as they should be ---------------------------------
;;
;; Those only the user can read are fine, so they are one row together, a
;; check mark with how many and of what, never a row each: a list of what
;; is in order only hides what is not.

;; (key . count) for each key, in the order each first came.
(define (tally keys)
  (define (bump acc key)
    (cond ((null? acc) (list (cons key 1)))
          ((equal? (caar acc) key) (cons (cons key (+ (cdar acc) 1)) (cdr acc)))
          (else (cons (car acc) (bump (cdr acc) key)))))
  (let loop ((keys keys) (acc '()))
    (if (null? keys)
        acc
        (loop (cdr keys) (bump acc (car keys))))))

;; At most three kinds named, then how many more.
(define (kinds-subtitle tallied name)
  (let* ((named (take tallied 3))
         (rest (length (drop tallied 3)))
         (parts (map (lambda (t) (msg (G_ "{what} ({n})") (list 'what (name (car t))) (list 'n (cdr t))))
                     named)))
    (apply join (if (> rest 0)
                    (append parts (list (msgn (N_ "and {n} more kind" "and {n} more kinds") rest (list 'n rest))))
                    parts))))

(define (ok-row n title-forms tallied name)
  (list 'row (list 'verdict 'ok)
        (list 'title (msgn title-forms n (list 'n n)))
        (list 'subtitle (kinds-subtitle tallied name))))

;; A section for the findings pred keeps, or nothing. Home has a row per
;; group: each row's short says how many, the same
;; words on every row, said once; summary is what Home says while all in
;; it is fine, or #f.
(define (section areas entries pred title description summary)
  (let* ((mine (keep (lambda (e) (pred (cdr e))) entries))
         (short (list 'short (msgn (N_ "{n} secret" "{n} secrets") (length mine) (list 'n (length mine))))))
    (if (null? mine)
        '()
        (cons (append (list 'section (list 'title (msg title)) (list 'description (msg description)))
                      (if summary (list (list 'summary summary)) '()))
              (map (lambda (e) (append (row areas e) (list short))) mine)))))

;; Those only the user can read: one row, never a row each.
(define (only-you-section findings summary-n)
  (let* ((mine (map cdr (keep (lambda (e) (< (field (cdr e) 'reach) 2)) findings)))
         (n (length mine))
         (forms (N_ "{n} secret found, only you can read it" "{n} secrets found, only you can read them")))
    (if (= n 0)
        '()
        (list (list 'section (list 'title (msg (G_ "Only you can read these")))
                    (list 'description (msg (G_ "This is how [[secrets|Glossary#secret]] should be kept. They are counted here, not listed one by one.")))
                    (list 'summary (msgn forms n (list 'n n)))
                    ;; The chevron in the header leads to the whole list.
                    (list 'fix 'only-you-all (list 'item summary-n)))
              (append (ok-row n forms (tally (map (lambda (i) (field i 'reason)) mine)) reason-text)
                      (list (list 'short (msgn (N_ "{n} secret" "{n} secrets") n (list 'n n)))))))))

;; --- The user's own list --------------------------------------------------

(define (own? item) (field item 'entry))

;; The entry that found a finding, as the user wrote it.
(define (entry-text looks item)
  (let loop ((ls looks))
    (cond ((null? ls) "?")
          ((= (field (car ls) 'index) (field item 'entry)) (field (car ls) 'text))
          (else (loop (cdr ls))))))

(define (own-row areas looks entry)
  (let* ((n (car entry))
         (item (cdr entry))
         (far (remote? areas item))
         (bad (problem? item))
         (head (list 'row
                     (list 'verdict (cond ((and bad far) 'unknown) (bad 'warning) (else 'ok)))
                     (list 'title (list 'text (shown-path areas item)))
                     (list 'subtitle
                           (join (reach-text item)
                                 (list 'text (octal (field item 'mode)))
                                 (msg (G_ "found by {entry}") (list 'entry (entry-text looks item))))))))
    (if bad
        (append head (list (list 'fix 'make-private (list 'item n))))
        head)))

(define (worst rows)
  (let loop ((rows rows) (v 'ok))
    (if (null? rows)
        v
        (let ((r (field (car rows) 'verdict)))
          (loop (cdr rows)
                (cond ((or (eq? v 'warning) (eq? r 'warning)) 'warning)
                      ((or (eq? v 'unknown) (eq? r 'unknown)) 'unknown)
                      (else 'ok)))))))

(define (take lst n)
  (if (or (null? lst) (<= n 0)) '() (cons (car lst) (take (cdr lst) (- n 1)))))

(define (drop lst n)
  (if (or (null? lst) (<= n 0)) lst (drop (cdr lst) (- n 1))))

;; Its own group. Those others can read are a row each, naming the entry
;; that found it: at most show-up-to of them, then a row saying how many
;; there are, whose chevron leads to a page with all that were sent (the
;; own-list line names it). Those only the user can read are one row.
(define (own-section areas looks own-entries own-line own-line-n)
  (if (or (not own-line) (null? own-entries))
      '()
      (let* ((up-to (field own-line 'show-up-to))
             (count (field own-line 'count))
             (bad-count (+ (field own-line 'others) (field own-line 'groups)))
             (ok-count (- count bad-count))
             (bad-entries (keep (lambda (e) (problem? (cdr e))) own-entries))
             (ok-items (map cdr (keep (lambda (e) (not (problem? (cdr e)))) own-entries)))
             (rows (map (lambda (e) (own-row areas looks e)) bad-entries))
             (listed (take rows up-to))
             (rest (drop rows up-to))
             (forms (N_ "{n} file found by your list, only you can read it"
                        "{n} files found by your list, only you can read them"))
             (short (list 'short (msgn (N_ "{n} file" "{n} files") count (list 'n count))))
             (more (if (or (pair? rest) (< (length rows) bad-count))
                       (list (list 'row (list 'verdict (worst rest))
                                   (list 'title (msg (G_ "Showing {shown} of {count}")
                                                     (list 'shown (length listed)) (list 'count bad-count)))
                                   (list 'subtitle (msg (G_ "The list is cut short here")))
                                   (list 'fix 'own-list-all (list 'item own-line-n))))
                       '()))
             (fine (if (> ok-count 0)
                       (list (ok-row ok-count forms
                                     (tally (map (lambda (i) (entry-text looks i)) ok-items))
                                     (lambda (text) (list 'text text))))
                       '())))
        (cons (list 'section (list 'title (msg (G_ "From Your Own List")))
                    (list 'description (msg (G_ "Found by the names you added under Parameters, judged by who can read them.")))
                    (list 'summary (msgn forms count (list 'n count)))
                    (list 'fix 'own-list-all (list 'item own-line-n)))
              (map (lambda (r) (append r (list short))) (append listed more fine))))))

(define (count-of pred entries)
  (length (keep (lambda (e) (pred (cdr e))) entries)))

;; Reachable on a network folder only: not known for sure.
(define (verdict summary far-problems)
  (let ((reachable (+ (field summary 'others) (field summary 'groups))))
    (cond ((not (= (field summary 'status) 0)) 'unknown)
          ((> (- reachable far-problems) 0) 'warning)
          ((> far-problems 0) 'unknown)
          (else 'ok))))

(define (quick? input)
  (equal? (section-of input 'level) '("quick")))

(define (head summary own-line quick far-problems)
  (let* ((own-reach (if own-line (+ (field own-line 'others) (field own-line 'groups)) 0))
         (v (let ((v (verdict summary far-problems)))
              (if (and (eq? v 'ok) (> own-reach 0)) 'warning v)))
         (count (+ (field summary 'count) (if own-line (field own-line 'count) 0)))
         (reachable (- (+ (field summary 'others) (field summary 'groups) own-reach) far-problems))
         (title
          (cond ((eq? v 'warning)
                 (msgn (N_ "{n} secret can be read by others"
                           "{n} secrets can be read by others")
                       reachable (list 'n reachable)))
                ((and (> far-problems 0) (= (field summary 'status) 0))
                 (msgn (N_ "{n} secret on a network folder may be readable by others"
                           "{n} secrets on network folders may be readable by others")
                       far-problems (list 'n far-problems)))
                ((and (eq? v 'ok) (= count 0))
                 (msg (G_ "No secrets found in your home folder")))
                ((eq? v 'ok)
                 (msgn (N_ "{n} secret found, only you can read it"
                           "{n} secrets found, only you can read them")
                       count (list 'n count)))
                (else (msg (G_ "Your home folder could not be searched")))))
         ;; What the plugin does; at Quick, how far it looked.
         (description
          (if quick
              (msg (G_ "The program looks for files that hold [[secrets|Glossary#secret]], such as [[key files|Glossary#key-file]] and stored logins, and says who besides you can read them. At the Quick level it goes by file names only; the Normal level also reads the start of files."))
              (msg (G_ "The program looks for files that hold [[secrets|Glossary#secret]], such as [[key files|Glossary#key-file]] and stored logins, and says who besides you can read them.")))))
    (list 'report (list 'verdict v) (list 'title title) (list 'description description)
          ;; What is listed, or why nothing is.
          (list 'lead
                (cond ((> count 0)
                       (msg (G_ "The files found, those others can read first. Each row says where the file is and who can read it, never what is in it.")))
                      ((not (eq? v 'ok))
                       (msg (G_ "The search did not go through, so nothing is known about the files it did not reach.")))
                      (quick
                       (msg (G_ "Nothing is listed, since no file name suggested a secret.")))
                      (else
                       (msg (G_ "Nothing is listed, since no secrets were found where the program searched."))))))))

;; --- What was searched ---------------------------------------------------
;;
;; Where the search went at this level and what it left out, one row each,
;; in a group of its own rather than as notes after the report, which are
;; easily overlooked. Facts, so no row on Home while all went through; a
;; folder that could not be searched makes it unknown, and then it does.

(define (stats-of stats index)
  (cond ((null? stats) #f)
        ((= (field (car stats) 'index) index) (car stats))
        (else (stats-of (cdr stats) index))))

;; How many were looked at, and how long it took.
(define (size-parts s)
  (if s
      (let ((n (field s 'entries))
            (minutes (quotient (+ (field s 'seconds) 59) 60)))
        (list (msgn (N_ "{n} file or folder" "{n} files and folders") n (list 'n n))
              (if (< (field s 'seconds) 60)
                  (msg (G_ "under a minute"))
                  (msg (G_ "{minutes} min") (list 'minutes minutes)))))
      '()))

;; How much of each file was read at this level.
(define (read-part quick entries)
  (let ((r (first-with 'read-limit entries)))
    (cond (quick (msg (G_ "by file name only")))
          ((not r) #f)
          ((= (field r 'bytes) 0) (msg (G_ "every file read in full")))
          (else (msg (G_ "the start of files read, up to {size} KiB")
                     (list 'size (quotient (field r 'bytes) 1024)))))))

(define (caches-part s)
  (let ((n (if s (count-field s 'caches) 0)))
    (if (> n 0)
        (msgn (N_ "{n} cache folder left out" "{n} cache folders left out") n (list 'n n))
        #f)))

(define (home-row summary quick entries stats)
  (if (not (= (field summary 'status) 0))
      (list 'row (list 'verdict 'unknown) (list 'title (msg (G_ "Your home folder could not be searched")))
            (list 'subtitle (msg (G_ "Nothing is known about the files that were not searched."))))
      (let* ((s (stats-of stats 0))
             (parts (keep (lambda (x) x)
                          (append (size-parts s)
                                  (list (read-part quick entries) (caches-part s))))))
        (list 'row (list 'verdict 'ok) (list 'title (msg (G_ "Your home folder")))
              (list 'subtitle (if (null? parts) (msg (G_ "Searched")) (apply join parts)))))))

;; A folder inside the home folder as "~/…", as the findings are shown.
(define (tilde home path)
  (let ((n (string-length home)))
    (if (and (> (string-length path) n) (string=? (substring path 0 n) home)
             (char=? (string-ref path n) #\/))
        (string-append "~" (substring path n))
        path)))

(define (area-row home a stats)
  (let ((title (list 'title (list 'text (tilde home (field a 'path))))))
    (case (field a 'status)
      ((0) (list 'row (list 'verdict 'ok) title
                 (list 'subtitle (let ((s (stats-of stats (field a 'index))))
                                   (apply join (append (list (msg (G_ "Network folder"))
                                                             (msg (G_ "by file name only")))
                                                       (size-parts s)
                                                       (keep (lambda (x) x) (list (caches-part s)))))))))
      ((3) (list 'row (list 'verdict 'ok) title
                 (list 'subtitle (join (msg (G_ "Network folder"))
                                       (msg (G_ "searched at the Thorough level only"))))))
      ((4) (list 'row (list 'verdict 'ok) title
                 (list 'subtitle (join (msg (G_ "On a removable disk")) (msg (G_ "not searched"))))))
      ((1) (list 'row (list 'verdict 'unknown) title
                 (list 'subtitle (msg (G_ "Could not be searched")))))
      (else #f))))

(define (searched-section summary quick entries areas stats)
  (let* ((home (if (null? areas) "" (field (car areas) 'path)))
         (others (keep (lambda (a) (or (> (field a 'index) 0) (not (= (field a 'status) 0)))) areas))
         (rows (cons (home-row summary quick entries stats)
                     (keep (lambda (x) x) (map (lambda (a) (area-row home a stats)) others))))
         (unknown (length (keep (lambda (r) (eq? (field r 'verdict) 'unknown)) rows))))
    (cons (append (list 'section (list 'title (msg (G_ "What Was Searched")))
                        (list 'description (msg (G_ "Where the search went at this level, and what it left out."))))
                  (if (> unknown 0) '() (list (list 'info))))
          rows)))

;; Findings checked again after a fix, since the collection: said, so the
;; report is not taken for a whole new search.
(define (rechecked-notes entries)
  (let ((r (first-with 'rechecked entries)))
    (if r
        (list (list 'note (msgn (N_ "{n} finding was checked again at {when}, after a fix; the rest is from the search."
                                    "{n} findings were checked again, the last at {when}, after a fix; the rest is from the search.")
                                (field r 'count)
                                (list 'n (field r 'count)) (list 'when (field r 'when)))))
        '())))

(define (notes summary stats shown-problems)
  (let ((shown (list 'shown (field summary 'shown)))
        (count (list 'count (field summary 'count)))
        (reachable (+ (field summary 'others) (field summary 'groups))))
    (append
     ;; Those others can reach come first, so when all of them are shown,
     ;; the rest are only the user's: say so, not just that some are missing.
     (cond ((not (< (field summary 'shown) (field summary 'count))) '())
           ((>= shown-problems reachable)
            (list (list 'note (msg (G_ "Showing {shown} of the {count} secrets found. Those not shown can only be read by you.")
                                   shown count))))
           (else
            (list (list 'note (msg (G_ "Showing {shown} of the {count} secrets found. Some that others can read are not shown: fix these first, then check again.")
                                   shown count)))))
     '())))

(define (report input)
  (let* ((entries (numbered (section-of input 'collection)))
         (summary (first-with 'secrets entries))
         (areas (map cdr (keep (lambda (e) (eq? (car (cdr e)) 'area)) entries)))
         ;; Not searched areas keep index 0 in their line; only searched ones
         ;; are areas findings belong to.
         (searched (keep (lambda (a) (= (field a 'status) 0)) areas))
         (all-findings (keep (lambda (e) (eq? (car (cdr e)) 'secret)) entries))
         ;; The user's own list's findings, apart from the program's own.
         (findings (keep (lambda (e) (not (own? (cdr e)))) all-findings))
         (own-entries (keep (lambda (e) (own? (cdr e))) all-findings))
         (own-line (first-with 'own-list entries))
         (summary-n (let loop ((es entries))
                      (cond ((null? es) #f)
                            ((eq? (car (cdar es)) 'secrets) (caar es))
                            (else (loop (cdr es))))))
         (own-line-n (let loop ((es entries))
                       (cond ((null? es) #f)
                             ((eq? (car (cdar es)) 'own-list) (caar es))
                             (else (loop (cdr es))))))
         (looks (map cdr (keep (lambda (e) (eq? (car (cdr e)) 'look-for)) entries)))
         (stats (map cdr (keep (lambda (e) (eq? (car (cdr e)) 'area-stats)) entries)))
         (far (lambda (item) (and (problem? item) (remote? searched item))))
         (far-problems (count-of far findings)))
    (if (not summary)
        (list (list 'report (list 'verdict 'unknown)
                    (list 'title (msg (G_ "Your home folder could not be searched")))
                    (list 'description (msg (G_ "The program looks for files that hold [[secrets|Glossary#secret]], such as [[key files|Glossary#key-file]] and stored logins, and says who besides you can read them.")))
                    (list 'lead (msg (G_ "Nothing is known about the files that were not searched.")))))
        (append
         (list (head summary own-line (quick? input) far-problems))
         ;; Why it matters, with the one link to the wiki.
         (list (list 'note (msg (G_ "A [[secret|Glossary#secret]] is only as safe as the file it is in. If another account on this computer can read the file, so can every program that runs as that account."))
                     (list 'more "Private-Files")))
         (section searched findings
                  (lambda (i) (and (= (field i 'reach) 3) (not (far i))))
                  (G_ "Every account can read these")
                  (G_ "Any other account on this computer can read them, including programs running as those accounts.")
                  #f)
         (section searched findings
                  (lambda (i) (and (= (field i 'reach) 2) (not (far i))))
                  (G_ "Members of a group can read these")
                  (G_ "Accounts in a group that has access to the file, or to a folder on the way, can read them.")
                  #f)
         (section searched findings far
                  (G_ "On network folders, perhaps readable by others")
                  (G_ "This computer shows them as readable by others, but on a network folder the server decides.")
                  #f)
         (only-you-section findings summary-n)
         (own-section searched looks own-entries own-line own-line-n)
         (searched-section summary (quick? input) entries areas stats)
         (rechecked-notes entries)
         (notes summary stats (count-of problem? findings))))))
