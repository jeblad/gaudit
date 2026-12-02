;; SPDX-License-Identifier: GPL-3.0-only
;; Antivirus: the report on the collection ("gaudit-orchestrator antivirus quick").
;;
;; Evaluated by gaudit-engine in (ice-9 sandbox): pure bindings only, no I/O.
;; The input is data, never code:
;;
;;   (input (system ...) (level "...")
;;          (collection (av-clamav (installed 0|1) (signatures 0|1) (age-days N)
;;                                 (updater "service"|"timer"|"cron"|"none") (onaccess 0|1)
;;                                 (scans N) (crontab 0|1|2) (clamtk 0|1) (clamui 0|1)
;;                                 (own 0|1|2|3) (own-profile "...") (last 0|1|2) (last-days N) (infected N)
;;                                 (own-method "clamscan"|"clamd"|"") (daemon 0|1|2))
;;                      (av-disks (state 0|1|2|3) (again "1h"|"4h"|"8h"|"1d"|"4d"|"1w"|""))
;;                      (av-disk (uuid "...") (name "...") (days D) (how 0|1|2) (found N) (unfinished 0|1))   each disk scanned
;;                      (av-end (programs N))))
;;
;; After the Firewall (John, 2026-11-23): no antivirus program, no
;; signatures, signatures older than a week, or nothing that keeps them up
;; to date is a warning, also on Home; no scan set up, and no program to
;; scan with, are recommendations; with a program to scan with, Home has a
;; check mark (a pat on the back, as under Firewall). Texts are English
;; msgids in the plugin's own text domain (G_, and N_ for a singular and
;; plural pair).
;;
;; The program's own scan (John, 2026-11-23): ClamTk is no longer kept up
;; and ClamUI is being left, so the program can set up a minimum scan of
;; the home folder itself. Files found in its last scan are a warning, also
;; on Home; a scan overdue or not finished is a recommendation; with it on,
;; Home has a check mark. With no scan of any kind, the recommendation
;; leads to the program's own scan when no program to scan with is there,
;; and to that program when one is. The scan's method (John, 2026-11-23):
;; clamscan, or ClamAV's service (clamd), which then has to start with the
;; computer, or the scan cannot run: a warning, also on Home. Scanning
;; opens with a row on whether ClamAV's service starts with the computer,
;; a recommendation to start it when it does not; with no antivirus
;; program, that row is the warning that none is installed (John,
;; 2026-11-23: the group for the program itself said nothing more).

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

(define (first-entry head entries)
  (cond ((null? entries) #f)
        ((eq? (car (cdar entries)) head) (car entries))
        (else (first-entry head (cdr entries)))))

(define (entries-of head entries)
  (cond ((null? entries) '())
        ((eq? (car (cdar entries)) head) (cons (car entries) (entries-of head (cdr entries))))
        (else (entries-of head (cdr entries)))))

(define (msg text . args) (cons 'msg (cons text args)))
(define (msgn forms n . args) (cons 'msgn (append forms (cons n args))))

(define (row verdict title subtitle . more)
  (append (list 'row (list 'verdict verdict) (list 'title title) (list 'subtitle subtitle)) more))

(define (section title description . extra)
  ;; extra: (summary MSG), Home's subtitle while all in it is fine, or #f.
  (append (list 'section (list 'title (msg title)) (list 'description (msg description)))
          (keep (lambda (x) x) extra)))

(define (keep pred lst)
  (cond ((null? lst) '())
        ((pred (car lst)) (cons (car lst) (keep pred (cdr lst))))
        (else (keep pred (cdr lst)))))

(define (on? a key) (= (field a key) 1))
(define (fix id n) (list 'fix id (list 'item n)))
;; A row with its few words for its group's row on Home.
(define (with-short r m) (append r (list (list 'short m))))

(define max-age 7)  ; days: the daily signatures change several times a day

;; The profiles of av-scan.h: how often, and the days between scans.
(define (own-days p)
  (cond ((equal? p "daily") 1) ((equal? p "2days") 2) ((equal? p "weekly") 7) (else 16)))

(define (own-title p)
  (cond ((equal? p "daily") (msg (G_ "The program scans your home folder every day")))
        ((equal? p "2days") (msg (G_ "The program scans your home folder about every two days")))
        ((equal? p "weekly") (msg (G_ "The program scans your home folder every week")))
        (else (msg (G_ "The program scans your home folder about every two weeks")))))

(define (own-how c)
  (if (equal? (field c 'own-method) "clamd")
      (msg (G_ "With ClamAV's service, under your account"))
      (msg (G_ "With clamscan, under your account"))))

;; The program's scan asks ClamAV's service, which does not start.
(define (needs-daemon? c)
  (and (= (field c 'own) 1) (equal? (field c 'own-method) "clamd") (not (= (field c 'daemon) 2))))

(define (needs-daemon-subtitle c)
  (if (= (field c 'daemon) 0)
      (msg (G_ "ClamAV's service is not installed, so the scan cannot run"))
      (msg (G_ "ClamAV's service does not start with the computer, so the scan cannot run"))))

;; What of ClamAV starts with the computer, first in Scanning.
(define (startup-row c n)
  (cond ((and (= (field c 'daemon) 2) (on? c 'onaccess))
         (row 'ok (msg (G_ "ClamAV starts with the computer"))
              (msg (G_ "Its service keeps the signatures in memory, and files are scanned as they are opened"))))
        ((= (field c 'daemon) 2)
         (row 'ok (msg (G_ "ClamAV's service starts with the computer"))
              (msg (G_ "It keeps the signatures in memory, and scans what it is asked to"))))
        ;; Not running, while the program's scan needs it: a warning.
        ((needs-daemon? c)
         (row 'warning (msg (G_ "The program's scan needs ClamAV's service")) (needs-daemon-subtitle c) (fix 'daemon n)))
        ;; Not running: a recommendation to start it (John, 2026-11-23).
        ((= (field c 'daemon) 1)
         (row 'advice (msg (G_ "ClamAV's service does not run"))
              (msg (G_ "It is installed, but does not start with the computer")) (fix 'daemon n)))
        (else
         (row 'advice (msg (G_ "ClamAV's service does not run"))
              (msg (G_ "It is not installed")) (fix 'daemon n)))))

(define (ago n)
  (if (= n 0)
      (msg (G_ "today"))
      (msgn (N_ "{n} day ago" "{n} days ago") n (list 'n n))))

;; The rows for the program's own scan and its last result.
(define (own-rows c n)
  (let ((own (field c 'own)) (p (field c 'own-profile)) (last (field c 'last))
        (days (field c 'last-days)))
    (append
     (cond ((= own 1) (list (row 'ok (own-title p) (own-how c) (fix 'own n))))
           ((= own 2) (list (row 'advice (msg (G_ "The program's scan is switched off"))
                                 (msg (G_ "Its timer is there, but nothing starts it")) (fix 'own n))))
           ((= own 3) (list (row 'advice (msg (G_ "A scan with the program's name is there"))
                                 (msg (G_ "It is not the program's own, so the program leaves it alone")))))
           (else '()))
     (cond ((and (= own 1) (= last 0))
            (list (row 'ok (msg (G_ "No scan has finished yet")) (msg (G_ "The first one runs at the next time set")))))
           ((and (= own 1) (= last 1) (> days (* 2 (own-days p))))
            (list (row 'advice (msg (G_ "The last scan was {when}") (list 'when (ago days)))
                       (msg (G_ "The computer may have been off, or the scan stopped")) (fix 'own n))))
           ((and (= last 2) (> days 0))
            (list (row 'advice (msg (G_ "The last scan did not finish"))
                       (msg (G_ "It may have been stopped, or the computer switched off while it ran")) (fix 'own n))))
           ((= last 2)
            (list (row 'ok (msg (G_ "A scan is in progress")) (msg (G_ "Its result comes when it is done")))))
           (else '())))))

;; Findings (John, 2026-11-23): each file the last scan found, those the
;; collection could not list summed up, or that it found nothing. ce is
;; the av-clamav entry, found the av-found entries, numbered.
(define (finding-rows c n found)
  (let* ((last (field c 'last)) (days (field c 'last-days))
         (listed (length found)) (infected (field c 'infected))
         ;; Home says only how many (John, 2026-11-29: few are found, and
         ;; they are not tidied away from Home); the same words on every
         ;; row, said once.
         (count (list 'short (msgn (N_ "ClamAV found {n} file in your home folder"
                                       "ClamAV found {n} files in your home folder")
                                   (max infected listed) (list 'n (max infected listed))))))
    (append
     (map (lambda (e)
            (row 'warning (list 'text (field (cdr e) 'path))
                 (msg (G_ "Flagged as {signature}, {when}") (list 'signature (field (cdr e) 'signature))
                      (list 'when (ago days)))
                 (fix 'file (car e)) count))
          found)
     (cond ((and (= last 1) (> infected listed))
            (list (row 'warning (if (= listed 0)
                                    (msgn (N_ "{n} file found in the last scan" "{n} files found in the last scan")
                                          infected (list 'n infected))
                                    (msgn (N_ "{n} more file found in the last scan" "{n} more files found in the last scan")
                                          (- infected listed) (list 'n (- infected listed))))
                       (msg (G_ "They are not listed here; the scan's log names them")) (fix 'found n) count)))
           ((and (= last 1) (= infected 0) (= listed 0))
            (list (row 'ok (msg (G_ "The last scan found nothing")) (msg (G_ "Finished {when}") (list 'when (ago days))))))
           ((and (= last 2) (= listed 0))
            (list (row 'ok (msg (G_ "Nothing found so far")) (msg (G_ "The last scan has not finished")))))
           (else '())))))

(define (report input)
  (let* ((entries (numbered (section-of input 'collection)))
         (ce (first-entry 'av-clamav entries))
         (c (and ce (cdr ce)))
         (n (and ce (car ce)))
         (found-files (entries-of 'av-found entries)))
    (if (not c)
        (list (list 'report (list 'verdict 'unknown) (list 'title (msg (G_ "The antivirus could not be checked")))
                    (list 'description (msg (G_ "Nothing is known about the antivirus.")))))
        (let* ((installed (on? c 'installed))
               (none-sig (and installed (not (on? c 'signatures))))
               (old (and installed (on? c 'signatures) (> (field c 'age-days) max-age)))
               (no-updater (and installed (equal? (field c 'updater) "none")))
               (tool (or (on? c 'clamtk) (on? c 'clamui)))
               (found (and installed (= (field c 'last) 1) (> (field c 'infected) 0)))
               (own-on (and installed (= (field c 'own) 1)))
               (no-daemon (and installed (needs-daemon? c)))
               ;; Something found on a disk put in (John, 2026-12-01).
               (disk-found (keep (lambda (e) (> (field (cdr e) 'found) 0)) (entries-of 'av-disk entries)))
               (verdict (if (or (not installed) none-sig old no-updater found no-daemon (pair? disk-found)) 'warning 'ok))
               (title (cond ((not installed) (msg (G_ "No antivirus program found")))
                            (none-sig (msg (G_ "ClamAV has no virus signatures")))
                            (old (msg (G_ "ClamAV's virus signatures are {days} days old") (list 'days (field c 'age-days))))
                            (no-updater (msg (G_ "Nothing keeps ClamAV's virus signatures up to date")))
                            (found (msgn (N_ "ClamAV found {n} file in your home folder" "ClamAV found {n} files in your home folder")
                                         (field c 'infected) (list 'n (field c 'infected))))
                            (no-daemon (msg (G_ "The program's scan needs ClamAV's service")))
                            ((pair? disk-found)
                             (msg (G_ "ClamAV found a harmful file on {disk}") (list 'disk (field (cdr (car disk-found)) 'name))))
                            (else (msg (G_ "ClamAV is installed, and its signatures are kept up to date"))))))
          (append
           (list (list 'report (list 'verdict verdict) (list 'title title)
                       (list 'description (msg (G_ "An antivirus program finds known harmful files by their signatures, which it must fetch again and again. Having it installed is not enough: the signatures have to be kept up to date, and it has to scan.")))))
           ;; One group per question, each one row on Home (John, 2026-11-29).
           ;; What of ClamAV starts with the computer, first (John, 2026-11-23).
           (if installed
               (list (section (G_ "ClamAV's Service")
                              (G_ "The part of ClamAV that runs all the time, keeping the signatures in memory."))
                     (startup-row c n))
               '())
           ;; What scans, as Flatpak's Kept Up to Date (John, 2026-11-23).
           (list (section (G_ "Scanning") (G_ "ClamAV finds something only in what it scans.")
                          (cond ((and own-on (not no-daemon)) (list 'summary (own-title (field c 'own-profile))))
                                ((> (field c 'scans) 0)
                                 (list 'summary (msgn (N_ "{n} scheduled scan is set up" "{n} scheduled scans are set up")
                                                      (field c 'scans) (list 'n (field c 'scans)))))
                                (else #f))))
           (if installed
               '()
               (append
                (list (row 'warning (msg (G_ "No antivirus program found"))
                           (msg (G_ "ClamAV is not installed")) (fix 'choose n)))
                ;; Its own scan left after ClamAV went (John, 2026-11-30): it fails
                ;; each time it starts.
                (if (= (field c 'own) 1)
                    (list (row 'warning (msg (G_ "The program's own scan cannot run"))
                               (msg (G_ "ClamAV is not installed, but its schedule is still there"))
                               (fix 'own n)))
                    '())))
           (if installed
               (append
                (if (on? c 'onaccess)
                    (list (row 'ok (msg (G_ "Files are scanned as they are opened"))
                               (msg (G_ "clamonacc is switched on"))))
                    '())
                (own-rows c n)
                ;; Schedules left behind (John, 2026-11-30): what they start is gone.
                (let ((broken (or (field c 'broken) 0)))
                  (if (> broken 0)
                      (list (row 'advice (msgn (N_ "{n} scheduled scan cannot run" "{n} scheduled scans cannot run")
                                               broken (list 'n broken))
                                 (msg (G_ "What it starts is no longer installed: left behind when a program was removed. Remove it in that program, or from your crontab or timers"))))
                      '()))
                (cond ((> (field c 'scans) 0)
                       (append
                        (list (row 'ok (msgn (N_ "{n} scheduled scan is set up" "{n} scheduled scans are set up")
                                             (field c 'scans) (list 'n (field c 'scans)))
                                   (if (= (field c 'own) 0)
                                       (msg (G_ "Files are scanned on a schedule"))
                                       (msg (G_ "Besides the program's own")))))
                        ;; Two schedules scanning the same (John, 2026-11-30): one is enough.
                        (if (= (field c 'own) 1)
                            (list (row 'advice (msg (G_ "Two schedules scan your files"))
                                       (msg (G_ "The program's own scan, and another program's: one is enough, and the program's own can be switched off"))
                                       (fix 'own n)))
                            '())))
                      ((not (= (field c 'own) 0)) '())
                      ((= (field c 'crontab) 2)
                       (list (row 'advice (msg (G_ "No scheduled scan found"))
                                  (msg (G_ "Your own crontab, where ClamTk keeps its schedule, cannot be read from here"))
                                  (fix (if tool 'scan 'own) n))))
                      (else
                       (list (row 'advice (msg (G_ "No scheduled scan found"))
                                  (msg (G_ "Files are scanned only when you ask")) (fix (if tool 'scan 'own) n))))))
               '())
           (if (and installed (or (> (field c 'last) 0) (pair? found-files)))
               (append
                (list (section (G_ "Findings")
                               (G_ "What ClamAV flagged as known harmful files in the last scan of your home folder.")
                               (cond ((and (= (field c 'last) 1) (= (field c 'infected) 0))
                                      (list 'summary (msg (G_ "The last scan found nothing · finished {when}")
                                                          (list 'when (ago (field c 'last-days))))))
                                     (else #f))))
                (finding-rows c n found-files))
               '())
           (if installed
               (append
                (list (section (G_ "Virus Signatures")
                               (G_ "What ClamAV knows harmful files by. New ones come several times a day.")
                               (list 'summary (msg (G_ "Up to date, and kept so by freshclam")))))
                (list (cond (none-sig
                             (row 'warning (msg (G_ "No virus signatures"))
                                  (msg (G_ "ClamAV cannot find anything without them")) (fix 'freshclam n)))
                            (old
                             (row 'warning (msg (G_ "The signatures are {days} days old") (list 'days (field c 'age-days)))
                                  (msg (G_ "They should change several times a day")) (fix 'freshclam n)))
                            (else
                             (row 'ok (msg (G_ "The signatures are up to date"))
                                  (if (= (field c 'age-days) 0)
                                      (msg (G_ "Changed today"))
                                      (msgn (N_ "Changed {n} day ago" "Changed {n} days ago") (field c 'age-days)
                                            (list 'n (field c 'age-days))))))))
                (list (let ((u (field c 'updater)))
                        (cond ((equal? u "service")
                               (row 'ok (msg (G_ "freshclam keeps them up to date"))
                                    (msg (G_ "Its service is switched on, and looks for new ones every hour"))))
                              ((equal? u "timer")
                               (row 'ok (msg (G_ "freshclam keeps them up to date"))
                                    (msg (G_ "A timer runs it now and then"))))
                              ((equal? u "cron")
                               (row 'ok (msg (G_ "freshclam keeps them up to date"))
                                    (msg (G_ "cron runs it now and then"))))
                              (else
                               (row 'warning (msg (G_ "Nothing keeps them up to date"))
                                    (msg (G_ "freshclam's service is switched off")) (fix 'freshclam n)))))))
               '())
           ;; A program to scan with (John, 2026-11-23), as under Firewall: a
           ;; check mark with one, a recommendation without.
           (if installed
               (list (section (G_ "A Program to Scan With")
                              (G_ "A program that scans files and folders, and sets up scheduled scans, without commands."))
                     (cond ((on? c 'clamtk)
                            (row 'ok (msg (G_ "ClamTk is installed")) (msg (G_ "A program to scan with, and to set up scheduled scans"))))
                           ((on? c 'clamui)
                            (row 'ok (msg (G_ "ClamUI is installed")) (msg (G_ "A program to scan with, and to set up scheduled scans"))))
                           (else
                            (row 'advice (msg (G_ "No program to scan with"))
                                 (msg (G_ "None is installed, so files and folders can only be scanned with commands"))
                                 (fix 'gui n)))))
               '())
           ;; Disks put in (John, 2026-12-01): off until the user switches it
           ;; on, so facts only, never a row on Home; one chevron, in the
           ;; header, to the page that switches it.
           (if installed (disks-put-in entries) '())
           (list (list 'note (msg (G_ "This shows that ClamAV is set up, not that the computer is free of harmful files. A scan that finds nothing means only that nothing it knows of was found.")))))))))

(define (again-msg id)
  (cond ((equal? id "1h") (msg (G_ "an hour")))
        ((equal? id "4h") (msg (G_ "4 hours")))
        ((equal? id "8h") (msg (G_ "8 hours")))
        ((equal? id "1d") (msg (G_ "a day")))
        ((equal? id "4d") (msg (G_ "4 days")))
        (else (msg (G_ "a week")))))

;; A disk as the page lists it: "NAME (UUID)", the UUID alone without a name.
(define (disk-label d)
  (if (equal? (field d 'name) "")
      (list 'text (field d 'uuid))
      (msg (G_ "{name} ({uuid})") (list 'name (field d 'name)) (list 'uuid (field d 'uuid)))))

(define (disks-put-in entries)
  (let* ((de (first-entry 'av-disks entries))
         (disks (entries-of 'av-disk entries))
         (found (keep (lambda (e) (> (field (cdr e) 'found) 0)) disks)))
    (if (not de)
        '()
        (let ((state (field (cdr de) 'state)))
          (append
           ;; Facts only, never a row on Home, while nothing is found; a
           ;; finding is a warning, also on Home. How it is set up is said
           ;; in the description, never as a row: the rows are the disks
           ;; (John, 2026-12-01: a row for the setting read as a disk).
           (list (append (list 'section (list 'title (msg (G_ "User-Mounted Disks")))
                               (list 'description
                                     (cond ((and (= state 1) (null? disks))
                                            (msg (G_ "A disk or USB stick plugged in is offered a scan, again after {time}. No disk has been scanned yet.")
                                                 (list 'time (again-msg (field (cdr de) 'again)))))
                                           ((= state 1)
                                            (msg (G_ "A disk or USB stick plugged in is offered a scan, again after {time}.")
                                                 (list 'time (again-msg (field (cdr de) 'again)))))
                                           ((= state 3)
                                            (msg (G_ "Its files were changed by hand, so the program leaves them as they are.")))
                                           (else
                                            (msg (G_ "Switched off: no scan is offered when a disk is plugged in."))))))
                         (if (null? found) (list (list 'info)) '())
                         (list (fix 'disks (car de)))))
           (map (lambda (e)
                  (let ((d (cdr e)))
                    (cond ((> (field d 'found) 0)
                           (with-short
                            (row 'warning (msg (G_ "ClamAV found a harmful file on {disk}") (list 'disk (disk-label d)))
                                 (msgn (N_ "{n} file found · nothing more was done with the disk"
                                           "{n} files found · nothing more was done with the disk")
                                       (field d 'found) (list 'n (field d 'found))))
                            (msg (G_ "Something found on {disk}") (list 'disk (disk-label d)))))
                          ((>= (field d 'days) 0)
                           ;; How the last scan was started (John, 2026-12-01): by
                           ;; hand from the page, or when plugged in; not known for
                           ;; a scan before this was noted.
                           (row 'ok (disk-label d)
                                (let ((when (list 'when (ago (field d 'days)))))
                                  (case (field d 'how)
                                    ((1) (msg (G_ "Scanned {when} by hand, nothing found") when))
                                    ((2) (msg (G_ "Scanned {when} when plugged in, nothing found") when))
                                    (else (msg (G_ "Scanned {when}, nothing found") when))))))
                          (else
                           (row 'advice (disk-label d)
                                (msg (G_ "Its scan is not finished; it goes on when the disk is plugged in again")))))))
                disks))))))
