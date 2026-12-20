;; SPDX-License-Identifier: GPL-3.0-only
;; Backup: the report on the collection ("gaudit-orchestrator backup quick").
;;
;; Evaluated by gaudit-engine in (ice-9 sandbox): pure bindings only, no I/O.
;; The input is data, never code:
;;
;;   (input (system ...) (level "...")
;;          (collection (bk-set (tool "pika"|"dejadup") (app "...") (engine "...") (where "...") (drive "...")
;;                              (disk 0|1|2) (scheduled 0|1|2) (every "...") (every-days N) (battery 0|1|2)
;;                              (encrypted 0|1|2) (last 0|1) (last-days N) (outcome "..."))
;;                      (bk-tool (id "...") (how "flatpak"|"package"))
;;                      (bk-engine (id "borg"|"restic"|"duplicity"))  not used here
;;                      (bk-monitor (tool "pika"|"vorta") (app "flatpak"|"package") (login 0|1|2))
;;                          whether the program that runs the schedule starts at login
;;                      (bk-read (tool "vorta"))   Vorta's database was read
;;                      (bk-own (state 0|1|2|3) (repo "...") (every "...") (keep "...") (borg 0|1) (keyring 0|1))
;;                      (bk-cloud (set N) (path "~/..."))   after its set: a cloud folder it takes in
;;                      (bk-mount (set N) (path "~/...") (kind "net"|"skipped"))
;;                          after its set: a network mount it takes in, or a local filesystem it skips
;;                      (bk-xs (configured 0|1) (period "week"|"day"|"") (disks N))
;;                      (bk-xs-disk (uuid "...") (volume "...") (name "...") (written N) (made N) (days D) (kept 0|1))
;;                      (bk-xs-folder (kind "include"|"exclude") (here 0|1) (path "/..."))
;;                      (bk-xs-cloud (keep N) (every "week"|"fortnight"|"month") (here 0|1) (written N) (made N)
;;                                   (days D) (read 0|1|2) (copies N) (last-bytes N) (bytes N) (unfinished 0|1)
;;                                   (service "...") (path "/..."))
;;                          the secondary copies' cloud folder, when one is chosen
;;                      (bk-xs-cloud-slot (id N) (marked 0|1) (state "whole"|"unfinished"|"empty"|"unknown")
;;                                        (days D) (bytes N) (name "..."))
;;                          one per position of its pool, in the setup's order
;;                      (bk-xs-box (keep N) (every "...") (read 0|1) (days D) (upload "ok"|"failed"|"nothing"|"none")
;;                                 (upload-days D) (changes 0|1) (pool 0|1|2))
;;                          kept by root, after bk-xs-cloud and its positions: the container, and the uploader's last run
;;                      (bk-xs-box-copy (days D) (bytes N) (uploaded 0|1) (copy "..."))
;;                      (bk-xs-move (to "root"|"folder") (state "ready"|"running"|"stopped"|"moved"|"failed")
;;                                  (copies N) (moved N))
;;                          the copies moved between the two ways, while the move is open
;;                          one per whole copy in the container, newest first
;;                      (bk-end (sets N) (more 0|1))))
;;
;; After Antivirus: the front ends (Deja Dup, Pika
;; Backup) are administration; the backup is what their backends made, so
;; the report reads the effect, per backup set up now: where it goes, when
;; it last succeeded, how the newest run ended. The computer needs at
;; least one backup that is up to date: none at all, or none up to date, is
;; a warning, also on Home, and so is a backup on the same disk as the home
;; folder, or a scheduled one whose last run failed or that is overdue. A
;; backup run by hand is a fact, not a warning, while another is up to date
;; (Deja Dup at upgrades, Pika every night). Texts are English msgids in
;; the plugin's own text domain (G_, and N_ for a singular and plural pair).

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

(define (entries-of head entries)
  (cond ((null? entries) '())
        ((eq? (car (cdar entries)) head) (cons (car entries) (entries-of head (cdr entries))))
        (else (entries-of head (cdr entries)))))

(define (first-entry head entries)
  (let ((all (entries-of head entries)))
    (if (null? all) #f (car all))))

(define (msg text . args) (cons 'msg (cons text args)))
(define (msgn forms n . args) (cons 'msgn (append forms (cons n args))))

(define (row verdict title subtitle . more)
  (append (list 'row (list 'verdict verdict) (list 'title title) (list 'subtitle subtitle)) more))

(define (section title description . extra)
  ;; extra: (summary MSG), Home's subtitle while all in it is fine, or #f.
  ;; description: a msgid, or a message made with msg or msgn.
  (append (list 'section (list 'title (msg title))
                (list 'description (if (pair? description) description (msg description))))
          (keep-true extra)))

(define (keep-true lst)
  (cond ((null? lst) '()) ((car lst) (cons (car lst) (keep-true (cdr lst)))) (else (keep-true (cdr lst)))))

;; A row with its few words for its group's row on Home.
(define (with-short r m) (append r (list (list 'short m))))

(define (fix id n) (list 'fix id (list 'item n)))

;; Programs whose backups are not read yet: Vorta's through its collector,
;; which counts here only when its database could not be read (no bk-read);
;; Back In Time's and luckyBackup's not at all.
(define unread-ids '("vorta" "backintime" "luckybackup"))

(define (any-of pred lst)
  (cond ((null? lst) #f) ((pred (car lst)) #t) (else (any-of pred (cdr lst)))))

(define (keep pred lst)
  (cond ((null? lst) '())
        ((pred (car lst)) (cons (car lst) (keep pred (cdr lst))))
        (else (keep pred (cdr lst)))))

(define (tool-name id)
  (cond ((equal? id "pika") "Pika Backup")
        ((equal? id "dejadup") "Déjà Dup")
        ((equal? id "vorta") "Vorta")
        ((equal? id "backintime") "Back In Time")
        ((equal? id "luckybackup") "luckyBackup")
        ((equal? id "timeshift") "Timeshift")
        (else id)))

(define (ago n)
  (if (= n 0)
      (msg (G_ "today"))
      (msgn (N_ "{n} day ago" "{n} days ago") n (list 'n n))))

(define (every-msg s)
  (let ((e (field s 'every)))
    (cond ((equal? e "hourly") (msg (G_ "every hour")))
          ((equal? e "daily") (msg (G_ "every day")))
          ((equal? e "weekly") (msg (G_ "every week")))
          ((equal? e "monthly") (msg (G_ "every month")))
          ((equal? e "days")
           (msgn (N_ "every day" "every {n} days") (field s 'every-days) (list 'n (field s 'every-days))))
          (else (msg (G_ "on a schedule"))))))

;; Days a scheduled backup may be old before it is overdue: twice its
;; interval and a day, for a computer that was off.
(define (allowed s)
  (let ((e (field s 'every)))
    (cond ((equal? e "hourly") 2)
          ((equal? e "daily") 3)
          ((equal? e "weekly") 15)
          ((equal? e "monthly") 62)
          ((equal? e "days") (+ 1 (* 2 (field s 'every-days))))
          (else 3))))

(define by-hand-days 7)  ; a backup run by hand counts as up to date this long

(define (scheduled? s) (= (field s 'scheduled) 1))
(define (made? s) (= (field s 'last) 1))
(define (same-disk? s) (= (field s 'disk) 1))
(define (failed? s) (and (scheduled? s) (equal? (field s 'outcome) "failed")))
(define (overdue? s) (and (scheduled? s) (or (not (made? s)) (> (field s 'last-days) (allowed s)))))
(define (problem? s) (or (same-disk? s) (failed? s) (overdue? s)))
;; A backup in Pika or Vorta whose schedule is switched on while nothing
;; starts the program that runs it (stopped: "tool/app" for each, such as
;; "pika/flatpak", whose program does not start at login): it looks set
;; up, and never runs. Pika's schedule runs in its monitor, Vorta's in
;; Vorta itself.
(define (never-starts? stopped s)
  (and (scheduled? s) (member (string-append (field s 'tool) "/" (field s 'app)) stopped) #t))

(define (current? s)
  (and (made? s) (not (same-disk? s)) (not (failed? s))
       (if (scheduled? s)
           (<= (field s 'last-days) (allowed s))
           (<= (field s 'last-days) by-hand-days))))

(define (own? s) (equal? (field s 'tool) "gaudit"))

(define (set-title s)
  (let ((tool (tool-name (field s 'tool))) (where (field s 'where)) (drive (field s 'drive)))
    (cond ((own? s) (msg (G_ "The program's own backup to {where}") (list 'where where)))
          ((not (equal? where "")) (msg (G_ "{tool} to {where}") (list 'tool tool) (list 'where where)))
          ((not (equal? drive "")) (msg (G_ "{tool} to the disk {drive}") (list 'tool tool) (list 'where drive)
                                        (list 'drive drive)))
          (else (msg (G_ "{tool}") (list 'tool tool))))))

;; A row's title is the program; where the copies go is a fragment of its
;; subtitle, after how the backup is made, so the program and its backups
;; are one row and one group.
(define (tool-title s)
  (if (own? s)
      (msg (G_ "The program's own backup"))
      (msg (G_ "{tool}") (list 'tool (tool-name (field s 'tool))))))

(define (where-msg s)
  (let ((where (field s 'where)) (drive (field s 'drive)))
    (cond ((not (equal? where "")) (msg (G_ "to {where}") (list 'where where)))
          ((not (equal? drive "")) (msg (G_ "to the disk {drive}") (list 'drive drive)))
          (else #f))))

(define (set-line verdict s status . more)
  (let ((w (where-msg s)))
    (apply row verdict (tool-title s) (if w (list 'join status w) status) more)))

(define (last-msg s)
  (if (made? s)
      (msg (G_ "last {when}") (list 'when (ago (field s 'last-days))))
      (msg (G_ "none made yet"))))

;; own-item: the bk-own entry's position, which the program's own backup's rows lead to.
;; stopped: as for never-starts?. backed: another backup runs on a schedule and
;; is up to date, so one that never starts is a recommendation, not a warning:
;; there may be several programs for backups, and one of them runs by itself.
(define (set-row own-item stopped backed e)
  (let* ((s (cdr e)) (n (car e))
         (fix (lambda (id n) (if (and (own? s) own-item) (list 'fix 'own (list 'item own-item)) (list 'fix id (list 'item n))))))
    (cond ((same-disk? s)
           (with-short
            (set-line 'warning s
                 (msg (G_ "On the same disk as your files, so it does not survive that disk failing")) (fix 'set n))
            (msg (G_ "{set} is on the same disk as your files") (list 'set (set-title s)))))
          ((never-starts? stopped s)
           (with-short
            (set-line (if backed 'advice 'warning) s
                 (msg (G_ "Its schedule is switched on, but nothing starts the program that runs it, so no backup is made by itself · {last}")
                      (list 'last (last-msg s)))
                 (fix 'start n))
            (msg (G_ "{set} never runs by itself") (list 'set (set-title s)))))
          ((failed? s)
           (with-short
            (set-line 'warning s
                 (msg (G_ "Its last run failed · {last}") (list 'last (last-msg s))) (fix 'set n))
            (msg (G_ "{set}: its last run failed") (list 'set (set-title s)))))
          ((and (scheduled? s) (not (made? s)))
           (with-short
            (set-line 'warning s
                 (msg (G_ "Runs {every}, but no backup has been made yet") (list 'every (every-msg s))) (fix 'set n))
            (msg (G_ "{set}: none made yet") (list 'set (set-title s)))))
          ((overdue? s)
           (with-short
            (set-line 'warning s
                 (msg (G_ "Runs {every}, but the last backup was {when}") (list 'every (every-msg s))
                      (list 'when (ago (field s 'last-days))))
                 (fix 'set n))
            (msg (G_ "{set} is overdue") (list 'set (set-title s)))))
          ((scheduled? s)
           (apply set-line 'ok s (msg (G_ "Runs {every} · {last}") (list 'every (every-msg s)) (list 'last (last-msg s)))
                  (if (own? s) (list (fix 'own n)) '())))
          ((own? s)
           (set-line 'advice s (msg (G_ "Switched off · {last}") (list 'last (last-msg s))) (fix 'own n)))
          (else
           (set-line 'ok s (msg (G_ "Run by hand · {last}") (list 'last (last-msg s))))))))

;; The most recent of those up to date, for Home's check mark.
(define (newest sets)
  (let loop ((sets sets) (best #f))
    (cond ((null? sets) best)
          ((and (current? (cdar sets))
                (or (not best) (< (field (cdar sets) 'last-days) (field best 'last-days))))
           (loop (cdr sets) (cdar sets)))
          (else (loop (cdr sets) best)))))

(define (count pred items)
  (let loop ((items items) (n 0))
    (if (null? items) n (loop (cdr items) (if (pred (cdar items)) (+ n 1) n)))))

(define (oldest-days sets)
  (let loop ((sets sets) (best #f))
    (cond ((null? sets) best)
          ((made? (cdar sets))
           (let ((d (field (cdar sets) 'last-days)))
             (loop (cdr sets) (if (or (not best) (< d best)) d best))))
          (else (loop (cdr sets) best)))))

(define (report input)
  (let* ((entries (numbered (section-of input 'collection)))
         (sets (entries-of 'bk-set entries))
         (stopped (map (lambda (e) (string-append (field (cdr e) 'tool) "/" (field (cdr e) 'app)))
                       (keep (lambda (e) (= (field (cdr e) 'login) 0)) (entries-of 'bk-monitor entries))))
         ;; Vorta's database read: a Vorta with no backup has none.
         (read-ids (map (lambda (e) (field (cdr e) 'tool)) (entries-of 'bk-read entries)))
         (tools (entries-of 'bk-tool entries))
         (end (first-entry 'bk-end entries))
         (own-e (first-entry 'bk-own entries))
         (own-state (if own-e (field (cdr own-e) 'state) 0))
         (own-item (and own-e (not (= own-state 3)) (car own-e)))
         (more (and end (= (field (cdr end) 'more) 1)))
         (best (newest sets))
         (n-end (if end (car end) 0))
         (none (null? sets))
         ;; Programs whose backups the program cannot read yet:
         ;; with nothing else found, not known, never "none" (unread-ids).
         (unread (keep (lambda (e) (and (member (field (cdr e) 'id) unread-ids)
                                         (not (member (field (cdr e) 'id) read-ids))))
                       tools))
         (unknown-none (and none (pair? unread)))
         ;; The program's own backup switched on with Borg gone, and beside
         ;; another program's.
         (own-on (and own-e (= own-state 1)))
         (own-no-borg (and own-on (= (field (cdr own-e) 'borg) 0)))
         ;; Another program's backup that runs by itself: an extra one taken
         ;; by hand, for safety, is fine; two running on
         ;; their own is what is doubtful.
         (others (keep (lambda (e) (and (not (own? (cdr e))) (scheduled? (cdr e))
                                         (not (never-starts? stopped (cdr e)))))
                       sets))
         (any-current (and best #t))
         (n-same (count same-disk? sets))
         (n-failed (count (lambda (s) (and (failed? s) (not (never-starts? stopped s)))) sets))
         ;; Backups that run by themselves and are up to date.
         (n-works (count (lambda (s) (and (current? s) (scheduled? s) (not (never-starts? stopped s)))) sets))
         (backed (> n-works 0))
         (n-stopped (if backed 0 (count (lambda (s) (never-starts? stopped s)) sets)))
         (n-overdue (count (lambda (s) (and (overdue? s) (not (same-disk? s)) (not (failed? s))
                                             (not (never-starts? stopped s))))
                           sets))
         ;; A filesystem in the home folder the program's own backup skips.
         (n-skipped (length (keep (lambda (e) (equal? (field (cdr e) 'kind) "skipped")) (entries-of 'bk-mount entries))))
         ;; A folder for the secondary copies that is not on this computer.
         (xs-on (let ((xs (first-entry 'bk-xs entries))) (and xs (= (field (cdr xs) 'configured) 1))))
         (n-folder-gone (if xs-on
                            (length (keep (lambda (e) (= (field (cdr e) 'here) 0)) (entries-of 'bk-xs-folder entries)))
                            0))
         ;; A disk for the secondary copies not kept from the account: the
         ;; program writes no copy to it until it is.
         (n-unkept (if xs-on
                       (length (keep (lambda (e) (= (field (cdr e) 'kept) 0)) (entries-of 'bk-xs-disk entries)))
                       0))
         ;; The cloud folder for the secondary copies: gone, or its copy overdue.
         (cloud (and xs-on (first-entry 'bk-xs-cloud entries)))
         (cloud-gone (and cloud (= (field (cdr cloud) 'here) 0)))
         (cloud-late (and cloud (not cloud-gone) (cloud-overdue? (cdr cloud))))
         ;; Kept by root: the last upload failed.
         (box (and xs-on (first-entry 'bk-xs-box entries)))
         ;; Root's pool not the user's.
         (box-apart (and box (= (field (cdr box) 'pool) 2)))
         ;; A move between the two ways stopped, failed, or to be confirmed.
         (move (and xs-on (first-entry 'bk-xs-move entries)))
         (move-open (and move (member (field (cdr move) 'state) '("stopped" "failed" "moved"))))
         (box-failed (and box (equal? (field (cdr box) 'upload) "failed")))
         (verdict (cond (unknown-none 'unknown)
                        ((or none (not any-current) (> n-same 0) (> n-failed 0) (> n-stopped 0) (> n-overdue 0) own-no-borg
                             (> n-skipped 0) (> n-folder-gone 0) (> n-unkept 0) cloud-gone cloud-late box-failed box-apart move-open)
                         'warning)
                        (else 'ok)))
         (title (cond (unknown-none (msg (G_ "The backups could not be read")))
                      (none (msg (G_ "No backup found")))
                      (own-no-borg (msg (G_ "The program's own backup cannot run")))
                      ((> n-same 0) (msg (G_ "A backup is on the same disk as your files")))
                      ((> n-failed 0) (msg (G_ "A backup's last run failed")))
                      ((> n-stopped 0) (msg (G_ "A backup never runs by itself")))
                      ((not any-current) (msg (G_ "No backup is up to date")))
                      ((> n-overdue 0) (msg (G_ "A backup is overdue")))
                      ((> n-skipped 0) (msg (G_ "Something in your home folder is not backed up")))
                      ((> n-unkept 0) (msg (G_ "A disk for the secondary copies is not protected")))
                      (cloud-gone (msg (G_ "The cloud folder for the secondary copies is not there")))
                      (cloud-late (msg (G_ "The secondary copy in the cloud is overdue")))
                      (box-failed (msg (G_ "The secondary copies could not be uploaded")))
                      (box-apart (msg (G_ "Root keeps other copies than the report shows")))
                      ((and move-open (equal? (field (cdr move) 'state) "moved"))
                       (msg (G_ "The moved copies are to be confirmed")))
                      (move-open (msg (G_ "The move of the copies is not done")))
                      ((> n-folder-gone 0) (msg (G_ "A folder for the secondary copies is not on this computer")))
                      (else (msg (G_ "Your files are backed up"))))))
    (append
     (list
     (list 'report (list 'verdict verdict) (list 'title title)
           (list 'description (msg (G_ "The program reads the backups set up on this computer: where each one goes, when it was last made, and whether something makes it on a schedule.")))
                     (list 'lead (msg (G_ "The backups of your files come first, then the secondary copies, and last the folders that need a closer look."))))
     (list 'note (msg (G_ "A disk can fail, a computer can be stolen, and a file can be deleted by mistake. A backup is a copy of your files somewhere else, made again and again, so what is lost here can be brought back."))
           (list 'more "Backup")))
     (if (and none (not unknown-none))
     ;; Nothing set up: the page shows Set Up a Backup in place of the
     ;; report, and Home one row, which leads there.
     (list (section (G_ "Backups") (G_ "Each backup set up now, where it goes, and when it was last made."))
           (row 'warning (msg (G_ "No backup found"))
                (msg (G_ "Nothing the program knows of copies your files elsewhere"))))
     (append
     ;; One group per question, each one row on Home: the backups, each by
     ;; the program that makes it, then the copies of them.
     (list (section (G_ "Backups") (G_ "Each program for backups, how its backups are made, where they go, and when the last was made.")
                    (and best
                         (list 'summary
                               (if (own? best)
                                   (msg (G_ "Your files are backed up · by the program's own backup, {when}")
                                        (list 'when (ago (field best 'last-days))))
                                   (msg (G_ "Your files are backed up · by {tool}, {when}")
                                        (list 'tool (tool-name (field best 'tool)))
                                        (list 'when (ago (field best 'last-days)))))))))
     (cond (unknown-none
            (map (lambda (e)
                   (row 'unknown (msg (G_ "Backups made with {tool} cannot be read yet")
                                      (list 'tool (tool-name (field (cdr e) 'id))))
                        (msg (G_ "The program sees that it is installed, but not yet what it has set up. Whether your files are backed up is not known"))))
                 unread))
           (else '()))
     (if own-no-borg
         (list (row 'warning (msg (G_ "The program's own backup cannot run"))
                    (msg (G_ "Borg is not installed, but its schedule is still there"))
                    (list 'fix 'own (list 'item (car own-e)))))
         '())
     (if (and own-on (pair? others))
         (list (row 'advice (msg (G_ "Two programs back up your files by themselves"))
                    (msg (G_ "The program's own backup and {tool}'s are both on a schedule. One is enough, and the program's own can be switched off. An extra backup taken by hand is fine")
                         (list 'tool (tool-name (field (cdr (car others)) 'tool))))
                    (list 'fix 'own (list 'item (car own-e)))))
         '())
     ;; None up to date, and nothing more particular says why.
     (if (and (not none) (not any-current) (= n-same 0) (= n-failed 0) (= n-stopped 0) (= n-overdue 0))
         (list (row 'warning (msg (G_ "No backup is up to date"))
                    (let ((d (oldest-days sets)))
                      (if d
                          (msg (G_ "The newest was made {when}") (list 'when (ago d)))
                          (msg (G_ "None has been made yet"))))
                    (if own-item (list 'fix 'own (list 'item own-item)) (fix 'none n-end))))
         '())
     (map (lambda (e) (set-row own-item stopped backed e)) sets)
     ;; A program installed with no backup found in it; one whose backups
     ;; are not read, when none was found at all, has its row above already.
     ;; Timeshift saves the system, not the files: a fact, never a backup.
     (map (lambda (e)
            (let ((id (field (cdr e) 'id)))
              (row 'ok (msg (G_ "{tool}") (list 'tool (tool-name id)))
                   (cond ((equal? id "timeshift")
                          (msg (G_ "Saves the system, not your files: it leaves your home folder out unless it is set to take it in")))
                         ((and (member id unread-ids) (not (member id read-ids)))
                          (msg (G_ "Its backups are not read yet")))
                         (else (msg (G_ "No backup found in it")))))))
          (keep (lambda (e)
                  (let ((id (field (cdr e) 'id)))
                    (and (not (any-of (lambda (x) (equal? (field (cdr x) 'tool) id)) sets))
                         (not (and unknown-none (member id unread-ids) (not (member id read-ids)))))))
                tools))
     (if more
         (list (row 'unknown (msg (G_ "More backups are set up than are shown"))
                    (msg (G_ "The program shows at most 16, and leaves out those it could not read"))))
         '())
     ;; The secondary copies on external disks: a row per disk, when it last
     ;; got a copy; one chevron, in the header, to their shared setup.
     (secondary-copies entries)
     (cloud-copies entries)
     (secondary-folders entries)
     ;; Backups are to wait for mains power.
     (let ((battery (entries-of-battery sets)))
       (if (null? battery)
           '()
           (cons (section (G_ "Waiting for Mains Power")
                          (G_ "A backup that runs on battery can drain it, and stop half done when it runs out."))
                 (map (lambda (e)
                        (row 'advice (msg (G_ "{tool} also runs on battery") (list 'tool (tool-name (field (cdr e) 'tool))))
                             (msg (G_ "A backup can wait until the computer is plugged in")) (fix 'battery (car e))))
                      battery))))
     ;; Cloud folders in backups: fetched over the network each time, so the
     ;; backup gets very slow.
     (cloud-in-backups entries sets)
     ;; What is mounted in the home folder.
     (mounts-in-home entries sets))))))

;; The sets that run on battery, for their advice rows.
(define (entries-of-battery sets)
  (cond ((null? sets) '())
        ((= (field (cdar sets) 'battery) 1) (cons (car sets) (entries-of-battery (cdr sets))))
        (else (entries-of-battery (cdr sets)))))

;; The secondary copies' group. Not set up: a recommendation. Set up: a
;; row per disk, a check mark once it has a copy, a recommendation while it
;; has none; Home's row says when the newest was written.
(define (secondary-copies entries)
  (let* ((xs (first-entry 'bk-xs entries))
         (disks (entries-of 'bk-xs-disk entries)))
    (cond ((not xs) '())
          ((= (field (cdr xs) 'configured) 0)
           (list (section (G_ "Secondary Copies")
                          (G_ "An extra copy on disks kept elsewhere, or in a cloud folder. It is the last line of defense if everything goes wrong.")
                          (list 'fix 'extstore (list 'item (car xs)))
                          (list 'more "Backup-Secondary-Copies"))
                 (row 'advice (msg (G_ "Secondary copies are not switched on"))
                      (msg (G_ "Two USB sticks that take turns are enough")))))
          ;; Only the cloud folder: no disk is chosen. A disk taken out is
          ;; out of reach of what runs on the account; the cloud folder is not.
          ((null? disks)
           (list (section (G_ "Secondary Copies on External Disks")
                          (G_ "An extra copy on disks kept elsewhere, which take turns. It is the last line of defense if everything goes wrong.")
                          (list 'fix 'extstore (list 'item (car xs)))
                          (list 'edit 'xs-disks)
                          (list 'more "Backup-Secondary-Copies"))
                 (with-short
                  (row 'advice (msg (G_ "No disk is chosen"))
                       (msg (G_ "A disk taken out is out of reach of ransomware")))
                  (msg (G_ "No disk is chosen")))))
          (else
           (let ((newest (let loop ((ds disks) (best #f))
                           (cond ((null? ds) best)
                                 ((and (>= (field (cdar ds) 'days) 0)
                                       (or (not best) (< (field (cdar ds) 'days) best)))
                                  (loop (cdr ds) (field (cdar ds) 'days)))
                                 (else (loop (cdr ds) best))))))
             (cons (section (G_ "Secondary Copies on External Disks")
                            (if (equal? (field (cdr xs) 'period) "day")
                                (G_ "An extra copy on disks kept elsewhere, each day one disk's turn. The last line of defense if everything goes wrong.")
                                (G_ "An extra copy on disks kept elsewhere, each week one disk's turn. The last line of defense if everything goes wrong."))
                            (and newest
                                 (list 'summary (msg (G_ "The newest copy was written {when}")
                                                     (list 'when (ago newest)))))
                            (list 'fix 'extstore (list 'item (car xs)))
                            ;; The disks are changed here: added, named, taken out.
                            (list 'edit 'xs-disks)
                            (list 'more "Backup-Secondary-Copies"))
                   (append
                    ;; One disk works, but stands by the computer while it
                    ;; is written.
                    (if (= (field (cdr xs) 'disks) 1)
                        (list (row 'advice (msg (G_ "Only one disk"))
                                   (msg (G_ "While a copy is written, the only one stands by the computer; a second disk that takes turns keeps one away"))))
                        '())
                   (map (lambda (e)
                          (let ((d (field (cdr e) 'days)) (item (list 'item (car e))) (name (xs-disk-name (cdr e))))
                            (cond
                             ;; Not kept from the account: anything on it
                             ;; could change the copies, so none is written.
                             ((= (field (cdr e) 'kept) 0)
                              (with-short
                               (row 'warning (list 'text name)
                                    (xs-disk-facts (cdr e) (msg (G_ "not protected, so programs on your account could change the copies on it, and none is written until it is: select it and press Protect")))
                                    item)
                               (msg (G_ "{disk} is not protected") (list 'disk name))))
                             ((>= d 0)
                                (with-short
                                 (row 'ok (list 'text name)
                                      (xs-disk-facts (cdr e) (msg (G_ "the last copy was written {when}") (list 'when (ago d))))
                                      item)
                                 (msg (G_ "{disk}, {when}") (list 'disk name) (list 'when (ago d)))))
                             (else
                                (with-short
                                 (row 'advice (list 'text name)
                                      (xs-disk-facts (cdr e) (msg (G_ "no copy has been written to it yet")))
                                      item)
                                 (msg (G_ "{disk} has no copy yet") (list 'disk name)))))))
                        disks))))))))

;; The secondary copies in a cloud folder: the folder, the newest copy, and
;; the room the copies take at the service. The program sees the folder on
;; this computer only, so the group says what it cannot see.
(define (cloud-days every)
  (cond ((equal? every "week") 7) ((equal? every "fortnight") 14) (else 30)))

(define (cloud-every every)
  (cond ((equal? every "week") (msg (G_ "every week")))
        ((equal? every "fortnight") (msg (G_ "about every two weeks")))
        (else (msg (G_ "every month")))))

;; Overdue as a scheduled backup is: twice its interval and a day.
(define (cloud-overdue? c)
  (and (>= (field c 'days) 0) (> (field c 'days) (+ (* 2 (cloud-days (field c 'every))) 1))))

;; A size in decimal units, rounded: copies are counted in gigabytes.
(define (size-msg b)
  (cond ((>= b 1000000000) (msg (G_ "{n} GB") (list 'n (quotient (+ b 500000000) 1000000000))))
        ((>= b 1000000) (msg (G_ "{n} MB") (list 'n (quotient (+ b 500000) 1000000))))
        (else (msg (G_ "{n} kB") (list 'n (max 1 (quotient (+ b 500) 1000)))))))

;; The services as Cloud Services names them, by its ids.
(define (cloud-service-name id)
  (let ((known (assoc id '(("dropbox" . "Dropbox") ("nextcloud" . "Nextcloud") ("owncloud" . "ownCloud")
                           ("mega" . "MEGA") ("pcloud" . "pCloud") ("tresorit" . "Tresorit")
                           ("onedrive" . "OneDrive") ("google-drive" . "Google Drive")
                           ("jottacloud" . "Jottacloud") ("proton-drive" . "Proton Drive")
                           ("webdav" . "WebDAV")))))
    (and known (cdr known))))

;; Where the copies are, for a row's title: the service, else the folder.
(define (cloud-where c)
  (or (cloud-service-name (field c 'service)) (field c 'path)))

;; A position's title: the name the user gave it, else the service and
;; its number.
(define (slot-title l where)
  (if (> (string-length (field l 'name)) 0)
      (list 'text (field l 'name))
      (msg (G_ "{where} #{n}") (list 'where where) (list 'n (field l 'id)))))

;; The copy before, in no position: with one copy kept it stays until the
;; new one is whole, so the service holds both. Its row is named after the
;; position whose newer copy took its place; it can be selected to be
;; deleted, but has no name of its own.
(define (cloud-old-rows c slots olds)
  (let ((where (cloud-where c)))
    (map (lambda (x)
           (let* ((o (cdr x))
                  (pos (let find ((ss slots))
                         (cond ((null? ss) #f)
                               ((= (field (cdar ss) 'id) (field o 'of)) (cdar ss))
                               (else (find (cdr ss))))))
                  (title (if pos
                             (msg (G_ "{name}, the copy before") (list 'name (slot-title pos where)))
                             (list 'text where))))
             (row 'ok title
                  (list 'join (msg (G_ "Written {when}") (list 'when (ago (field o 'days))))
                        (msg (G_ "takes {size}") (list 'size (size-msg (field o 'bytes))))
                        (msg (G_ "goes when the next copy is written")))
                  (list 'item (car x)))))
         olds)))

;; One row per position of the pool, in the setup's order, titled with the
;; name the user gave it, else the service and its number: when its copy
;; was written, or that it is not finished or not written yet, whether it is
;; marked for removal, and the room the copy takes. A marked one goes, with
;; its copy, when the next copy is written. Each row has its position's line
;; as its item, so the group can be changed in the report itself.
(define (cloud-slot-rows c slots at-service)
  (let* ((where (cloud-where c))
         (has-copy (any-of (lambda (x) (member (field (cdr x) 'state) '("whole" "unfinished"))) slots))
         (wholes (keep (lambda (x) (equal? (field (cdr x) 'state) "whole")) slots))
         (newest (let loop ((xs wholes) (best #f))
                   (cond ((null? xs) best)
                         ((or (not best) (< (field (cdar xs) 'days) best)) (loop (cdr xs) (field (cdar xs) 'days)))
                         (else (loop (cdr xs) best))))))
    (let loop ((xs slots) (first-empty #t))
      (if (null? xs)
          '()
          (let* ((x (car xs)) (l (cdr x)) (item (list 'item (car x)))
                 (state (field l 'state)) (marked (= (field l 'marked) 1)) (days (field l 'days))
                 (title (slot-title l where))
                 (mark (if marked
                           (list (msg (G_ "marked for removal")) (msg (G_ "goes when the next copy is written")))
                           '()))
                 (takes (append
                         (list (msg (G_ "takes {size}") (list 'size (size-msg (field l 'bytes)))))
                         ;; Kept by root, whether root has uploaded it is known.
                         (cond ((not at-service) '())
                               ((member (field l 'copy) at-service) (list (msg (G_ "at the service"))))
                               (else (list (msg (G_ "not uploaded yet")))))))
                 (overdue (and (equal? state "whole") newest (= days newest)
                               (cloud-overdue? (list 'c (list 'days days) (list 'every (field c 'every))))))
                 (subtitle
                  (cons 'join
                        (cond ((equal? state "whole")
                               (append (list (msg (G_ "Written {when}") (list 'when (ago days)))) mark takes
                                       (if overdue
                                           (list (msg (G_ "a new one is overdue: the program writes one only while the computer is on mains power")))
                                           '())))
                              ((equal? state "unfinished") (append (list (msg (G_ "Not finished yet"))) mark takes))
                              ((equal? state "unknown") (append (list (msg (G_ "Not known until the next copy is written"))) mark))
                              (else (append (list (msg (G_ "Not written yet"))) mark)))))
                 (r (cond (overdue
                           (with-short (row 'warning title subtitle item) (msg (G_ "The copy in the cloud is overdue"))))
                          (marked
                           (with-short (row 'advice title subtitle item) (msg (G_ "Marked for removal"))))
                          ((and (equal? state "empty") (not has-copy) first-empty)
                           (with-short (row 'advice title subtitle item) (msg (G_ "No copy in the cloud yet"))))
                          ((equal? state "unknown") (row 'advice title subtitle item))
                          ((equal? state "whole")
                           (with-short (row 'ok title subtitle item)
                                       (msg (G_ "In the cloud, {when}") (list 'when (ago days)))))
                          (else (row 'ok title subtitle item)))))
            (cons r (loop (cdr xs) (and first-empty (not (equal? state "empty"))))))))))

;; A move of the copies between the two ways (AGENTS.md): under way, a
;; row the editor gives a spinner and Abort; stopped or failed, a warning
;; whose page goes on or goes back; moved, a warning whose page confirms
;; they are at the service, which frees the old ones.
(define (move-rows entries)
  (let ((mv (first-entry 'bk-xs-move entries)))
    (if (not mv)
        '()
        (let* ((m (cdr mv)) (state (field m 'state)) (n (field m 'copies)) (done (field m 'moved))
               (to-root (equal? (field m 'to) "root"))
               (count (msgn (N_ "{done} of {n} copy moved" "{done} of {n} copies moved") n
                            (list 'done done) (list 'n n))))
          (cond
           ((member state '("ready" "running"))
            (list (row 'ok (if to-root
                               (msg (G_ "Moving the copies to root"))
                               (msg (G_ "Moving the copies to the cloud folder")))
                       (list 'join count (msg (G_ "it can take long")))
                       (list 'item (car mv)))))
           ((equal? state "moved")
            (list (with-short
                   (row 'warning (msg (G_ "Confirm that the copies are at the service"))
                        (list 'join count (msg (G_ "the old ones are freed once you confirm")))
                        (fix 'xs-move (car mv)))
                   (msg (G_ "The moved copies are to be confirmed")))))
           (else
            (list (with-short
                   (row 'warning (if (equal? state "failed")
                                     (msg (G_ "A copy could not be moved"))
                                     (msg (G_ "The move was stopped")))
                        (list 'join count (msg (G_ "go on, or back to the old way")))
                        (fix 'xs-move (car mv)))
                   (msg (G_ "The move of the copies is not done"))))))))))

;; The cloud's group, there whenever the secondary copies are set up. With
;; no cloud folder chosen, one row says so, as a fact: the disks are what is
;; recommended, and room at a service costs.
(define (cloud-copies entries)
  (let ((xs (first-entry 'bk-xs entries))
        (e (first-entry 'bk-xs-cloud entries)))
    (cond
     ((or (not xs) (= (field (cdr xs) 'configured) 0)) '())
     ((not e)
      (list (section (G_ "Secondary Copies in the Cloud")
                     (G_ "An extra copy in a cloud service's folder, which its program uploads. It guards against fire and theft, not ransomware.")
                     (list 'info)
                     (list 'fix 'extstore-cloud (list 'item (car xs)))
                     (list 'more "Backup-Secondary-Copies"))
            (row 'advice (msg (G_ "No cloud folder is chosen"))
                 (msg (G_ "Copies can also go to a cloud service's folder")))))
     (else
      (let* ((c (cdr e)) (days (field c 'days)) (here (= (field c 'here) 1)) (how (field c 'read))
             (keep-n (field c 'keep)) (slots (entries-of 'bk-xs-cloud-slot entries))
             ;; Kept by root: the same pool, and what root has uploaded.
             (box (first-entry 'bk-xs-box entries))
             (at-service (and box (map (lambda (x) (field (cdr x) 'copy))
                                       (keep (lambda (x) (= (field (cdr x) 'uploaded) 1))
                                             (entries-of 'bk-xs-box-copy entries))))))
        (cons (section (G_ "Secondary Copies in the Cloud")
                       (if box
                           (msgn (N_ "A copy {every}, {n} kept by [[root|Glossary#root]] and uploaded to the service, out of reach of your account."
                                     "A copy {every}, {n} kept by [[root|Glossary#root]] and uploaded to the service, out of reach of your account.")
                                 keep-n (list 'every (cloud-every (field c 'every))) (list 'n keep-n))
                           (msgn (N_ "A copy {every} to a cloud service's folder, {n} kept. It guards against fire and theft, not ransomware."
                                     "A copy {every} to a cloud service's folder, {n} kept. It guards against fire and theft, not ransomware.")
                                 keep-n (list 'every (cloud-every (field c 'every))) (list 'n keep-n)))
                       (and here (>= days 0) (not (cloud-overdue? c))
                            (list 'summary (msg (G_ "The newest copy was written {when}") (list 'when (ago days)))))
                       (list 'fix 'extstore-cloud (list 'item (car xs)))
                       ;; How many copies are kept is changed here.
                       (list 'edit 'xs-cloud)
                       (list 'more (if box "Backup-Secondary-Copies-Kept-by-Root" "Backup-Secondary-Copies")))
              (append
               (cond ((and (not here) box)
                      (list (with-short
                             (row 'warning (list 'text (field c 'path))
                                  (msg (G_ "Not there now, so no copy is kept: was it moved or removed?")))
                             (msg (G_ "The folder for the copies kept by root is not there")))))
                     ((not here)
                      (list (with-short
                             (row 'warning (list 'text (field c 'path))
                                  (msg (G_ "Not there now, so no copy is written to it: is the service's program set up, or the folder mounted?")))
                             (msg (G_ "The cloud folder is not there")))))
                     (else (append (cloud-slot-rows c slots at-service)
                                   (cloud-old-rows c slots (entries-of 'bk-xs-cloud-old entries)))))
               ;; Kept by root, an upload that failed.
               (if (and box (equal? (field (cdr box) 'upload) "failed"))
                   (list (with-short
                          (row 'warning (msg (G_ "The upload to the service"))
                               (list 'join (msg (G_ "The last one failed {when}") (list 'when (ago (field (cdr box) 'upload-days))))
                                     (msg (G_ "root's login at the service, or the remote's name, may be wrong"))))
                          (msg (G_ "The upload failed"))))
                   '())
               ;; Kept by root, root's pool not the user's: an error to put right
               ;; before the copies can rotate as they should. Last, where the
               ;; plus sign's row is; the editor takes that row away meanwhile.
               (if (and box (= (field (cdr box) 'pool) 2))
                   (list (with-short
                          (row 'warning (msg (G_ "Root keeps other copies than shown here"))
                               (msg (G_ "Root follows its own list, which a change did not reach"))
                               (fix 'xs-pool (car box)))
                          (msg (G_ "Root keeps other copies than the report shows"))))
                   '())
               ;; A move between the two ways: the group's last row while it
               ;; is open, the copy rows gray meanwhile.
               (move-rows entries))))))))

;; What the secondary copies take: two groups, changed in the report as the
;; disks are, while the copies are switched on. Facts only, with no row on
;; Home, while every folder is on this computer; one that is not is a
;; warning, also on Home: it may be meant, but something is off. A row with
;; no item (the whole backup, nothing left out) is not a folder and is not
;; selected.
(define (secondary-folders entries)
  (let ((xs (first-entry 'bk-xs entries))
        (folders (entries-of 'bk-xs-folder entries)))
    (if (or (not xs) (= (field (cdr xs) 'configured) 0))
        '()
        (let ((of (lambda (kind) (keep (lambda (e) (equal? (field (cdr e) 'kind) kind)) folders)))
              (folder-row (lambda (e)
                            (let ((what (if (equal? (field (cdr e) 'kind) "exclude")
                                            (msg (G_ "Left out, with everything in it"))
                                            (msg (G_ "Copied, with everything in it"))))
                                  (path (field (cdr e) 'path)))
                              (if (= (field (cdr e) 'here) 1)
                                  (row 'ok (list 'text path) what (list 'item (car e)))
                                  (with-short
                                   (row 'warning (list 'text path)
                                        (list 'join what
                                              (msg (G_ "not on this computer now: check how it is written, or whether its disk is plugged in")))
                                        (list 'item (car e)))
                                   (msg (G_ "{folder} is not on this computer") (list 'folder path)))))))
              (gone? (lambda (kind) (any-of (lambda (e) (and (equal? (field (cdr e) 'kind) kind) (= (field (cdr e) 'here) 0)))
                                            folders))))
          (append
           (cons (section (G_ "Folders in the Secondary Copies")
                          (G_ "Only these folders are copied; with none, the whole backup is. Limit them when the disk or the cloud has little room.")
                          (and (not (gone? "include")) (list 'info)) (list 'edit 'xs-include))
                 (if (null? (of "include"))
                     (list (row 'ok (msg (G_ "The whole backup")) (msg (G_ "No folder is chosen, so all of it is copied"))))
                     (map folder-row (of "include"))))
           (cons (section (G_ "Left Out of the Secondary Copies")
                          (G_ "Folders left out of the copies, with everything in them.")
                          (and (not (gone? "exclude")) (list 'info)) (list 'edit 'xs-exclude))
                 (if (null? (of "exclude"))
                     (list (row 'ok (msg (G_ "Nothing is left out")) (msg (G_ "No folder is chosen to leave out"))))
                     (map folder-row (of "exclude")))))))))

;; A disk is known by its UUID; the user's own name for it is its title,
;; else its volume name. All else is in the subtitle: the volume name only
;; when it is not the title, the UUID always, then its copies.
(define (xs-disk-name d)
  (if (> (string-length (field d 'name)) 0) (field d 'name) (field d 'volume)))

(define (xs-disk-facts d . more)
  (let ((name (field d 'name)) (volume (field d 'volume)))
    (cons 'join
          (append
           (if (and (> (string-length name) 0) (not (equal? name volume)))
               (list (list 'upcase (msg (G_ "volume name {volume}") (list 'volume volume))))
               '())
           (list (list 'upcase (msg (G_ "ID {uuid}") (list 'uuid (field d 'uuid)))))
           more))))

;; A backup's cloud folders: its bk-cloud entries, by the set's position
;; among the sets sent (counted from 0).
(define (clouds-of n entries)
  (keep (lambda (e) (= (field (cdr e) 'set) n)) (entries-of 'bk-cloud entries)))

(define (join-paths es)
  (if (null? es)
      ""
      (let loop ((es (cdr es)) (acc (field (cdr (car es)) 'path)))
        (if (null? es) acc (loop (cdr es) (string-append acc ", " (field (cdr (car es)) 'path)))))))

(define (cloud-in-backups entries sets)
  (let loop ((ss sets) (n 0) (rows '()))
    (if (null? ss)
        (if (null? rows)
            '()
            (cons (section (G_ "Cloud Folders in Backups")
                           (G_ "A backup fetches cloud folders over the network each time, which makes it slow. The service keeps those files already."))
                  (reverse rows)))
        (let* ((cs (clouds-of n entries))
               (tool (field (cdar ss) 'tool)))
          (loop (cdr ss) (+ n 1)
                (if (null? cs)
                    rows
                    (cons (with-short
                           (row 'advice
                                ;; The program never names itself in running text.
                                (if (equal? tool "gaudit")
                                    (msg (G_ "The program's own backup takes in cloud folders"))
                                    (msg (G_ "{tool} backs up cloud folders") (list 'tool (tool-name tool))))
                                (msg (G_ "{folders} · fetched over the network each time") (list 'folders (join-paths cs)))
                                (fix 'cloud (car (car cs))))
                           (if (equal? tool "gaudit")
                               (msg (G_ "The program's own backup takes in {folders}") (list 'folders (join-paths cs)))
                               (msg (G_ "{tool} backs up {folders}")
                                    (list 'tool (tool-name tool))
                                    (list 'folders (join-paths cs)))))
                          rows)))))))

;; Mounted in the home folder: a network mount a backup takes in is
;; fetched over the network each time (a recommendation, as cloud folders);
;; a local filesystem the program's own backup skips, since it stays within
;; one, is not backed up at all, while it looks as if it were (a warning).
(define (mounts-of n kind entries)
  (keep (lambda (e) (and (= (field (cdr e) 'set) n) (equal? (field (cdr e) 'kind) kind)))
        (entries-of 'bk-mount entries)))

(define (mounts-in-home entries sets)
  (let loop ((ss sets) (n 0) (rows '()))
    (if (null? ss)
        (if (null? rows)
            '()
            (cons (section (G_ "Mounted in Your Home Folder")
                           (G_ "Disks and network folders mounted inside your home folder, and what the backups do with them."))
                  (reverse rows)))
        (let* ((tool (field (cdar ss) 'tool))
               (net (mounts-of n "net" entries))
               (skipped (mounts-of n "skipped" entries))
               (net-row (if (null? net)
                            '()
                            (list (with-short
                                   (row 'advice
                                        (if (equal? tool "gaudit")
                                            (msg (G_ "The program's own backup takes in network folders"))
                                            (msg (G_ "{tool} backs up network folders") (list 'tool (tool-name tool))))
                                        (msg (G_ "{folders} · fetched over the network each time") (list 'folders (join-paths net)))
                                        (fix 'mount (car (car net))))
                                   (msg (G_ "{folders} fetched over the network") (list 'folders (join-paths net)))))))
               (skip-row (if (null? skipped)
                             '()
                             (list (with-short
                                    (row 'warning
                                         (msg (G_ "The program's own backup leaves out {folders}") (list 'folders (join-paths skipped)))
                                         (msg (G_ "Another filesystem mounted there: what is on it is not backed up"))
                                         (fix 'skipped (car (car skipped))))
                                    (msg (G_ "{folders} not backed up") (list 'folders (join-paths skipped))))))))
          (loop (cdr ss) (+ n 1) (append (reverse (append net-row skip-row)) rows))))))
