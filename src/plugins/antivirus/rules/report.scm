;; SPDX-License-Identifier: GPL-3.0-only
;; Antivirus: the report on the collection ("gaudit-orchestrator antivirus quick").
;;
;; Evaluated by gaudit-engine in (ice-9 sandbox): pure bindings only, no I/O.
;; The input is data, never code:
;;
;;   (input (system ...) (level "...")
;;          (collection (av-clamav (installed 0|1) (signatures 0|1) (age-days N)
;;                                 (updater "service"|"timer"|"cron"|"none") (onaccess 0|1)
;;                                 (scans N) (crontab 0|1|2) (clamtk 0|1) (clamui 0|1))
;;                      (av-end (programs N))))
;;
;; After the Firewall (John, 2026-11-23): no antivirus program, no
;; signatures, signatures older than a week, or nothing that keeps them up
;; to date is a warning, also on Home; no scan set up, and no program to
;; scan with, are recommendations; with a program to scan with, Home has a
;; check mark (a pat on the back, as under Firewall). Texts are English
;; msgids in the plugin's own text domain (G_, and N_ for a singular and
;; plural pair).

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

(define (msg text . args) (cons 'msg (cons text args)))
(define (msgn forms n . args) (cons 'msgn (append forms (cons n args))))

(define (row verdict title subtitle . more)
  (append (list 'row (list 'verdict verdict) (list 'title title) (list 'subtitle subtitle)) more))

(define (home verdict title subtitle)
  (list 'home (list 'verdict verdict) (list 'title title) (list 'subtitle subtitle)))

(define (on? a key) (= (field a key) 1))
(define (fix id n) (list 'fix id (list 'item n)))

(define max-age 7)  ; days: the daily signatures change several times a day

(define (report input)
  (let* ((entries (numbered (section-of input 'collection)))
         (ce (first-entry 'av-clamav entries))
         (c (and ce (cdr ce)))
         (n (and ce (car ce))))
    (if (not c)
        (list (list 'report (list 'verdict 'unknown) (list 'title (msg (G_ "The antivirus could not be looked at")))
                    (list 'description (msg (G_ "Nothing is known about the antivirus.")))))
        (let* ((installed (on? c 'installed))
               (none-sig (and installed (not (on? c 'signatures))))
               (old (and installed (on? c 'signatures) (> (field c 'age-days) max-age)))
               (no-updater (and installed (equal? (field c 'updater) "none")))
               (tool (or (on? c 'clamtk) (on? c 'clamui)))
               (verdict (if (or (not installed) none-sig old no-updater) 'warning 'ok))
               (title (cond ((not installed) (msg (G_ "No antivirus program found")))
                            (none-sig (msg (G_ "ClamAV has no virus signatures")))
                            (old (msg (G_ "ClamAV's virus signatures are {days} days old") (list 'days (field c 'age-days))))
                            (no-updater (msg (G_ "Nothing keeps ClamAV's virus signatures up to date")))
                            (else (msg (G_ "ClamAV is installed, and its signatures are kept up to date")))))
               (home-subtitle (cond ((not installed) (msg (G_ "An antivirus program finds known harmful files")))
                                    ((or none-sig old no-updater)
                                     (msg (G_ "Without new signatures, it does not know of new threats")))
                                    (else (msg (G_ "Nothing needs attention"))))))
          (append
           (list (list 'report (list 'verdict verdict) (list 'title title)
                       (list 'description (msg (G_ "An antivirus program finds known harmful files by their signatures, which it needs to get anew all the time. Having it installed is not enough: the signatures have to be kept up to date, and it has to scan.")))))
           (list (home verdict title home-subtitle))
           ;; A program to scan with (John, 2026-11-23), as under Firewall:
           ;; a check mark with one, a recommendation without.
           (cond ((and installed tool)
                  (list (home 'ok (msg (G_ "A program to scan with is installed"))
                              (if (on? c 'clamtk)
                                  (msg (G_ "{tool}: files and folders can be scanned without commands") (list 'tool "ClamTk"))
                                  (msg (G_ "{tool}: files and folders can be scanned without commands") (list 'tool "ClamUI"))))))
                 (installed
                  (list (home 'advice (msg (G_ "No program to scan with"))
                              (msg (G_ "Files and folders can only be scanned with commands")))))
                 (else '()))
           (list (list 'section (list 'title (msg (G_ "Antivirus Program")))
                       (list 'description (msg (G_ "ClamAV, the antivirus program the distributions ship.")))))
           (if installed
               (list (row 'ok (msg (G_ "ClamAV is installed")) (msg (G_ "clamscan is there to scan with"))))
               (list (row 'warning (msg (G_ "No antivirus program found"))
                          (msg (G_ "ClamAV is not installed")) (fix 'choose n))))
           (if installed
               (append
                (list (list 'section (list 'title (msg (G_ "Virus Signatures")))
                            (list 'description (msg (G_ "What ClamAV knows harmful files by. New ones come several times a day.")))))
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
                                    (msg (G_ "freshclam's service is switched off")) (fix 'freshclam n))))))
                (list (list 'section (list 'title (msg (G_ "Scanning")))
                            (list 'description (msg (G_ "ClamAV finds something only in what it scans.")))))
                (list (cond ((> (field c 'scans) 0)
                             (row 'ok (msgn (N_ "{n} scheduled scan is set up" "{n} scheduled scans are set up")
                                            (field c 'scans) (list 'n (field c 'scans)))
                                  (msg (G_ "Files are scanned on a schedule"))))
                            ((= (field c 'crontab) 2)
                             (row 'advice (msg (G_ "No scheduled scan found"))
                                  (msg (G_ "Your own crontab, where ClamTk keeps its schedule, cannot be read from here"))
                                  (fix 'scan n)))
                            (else
                             (row 'advice (msg (G_ "No scheduled scan found"))
                                  (msg (G_ "Files are scanned only when you ask")) (fix 'scan n)))))
                (if (on? c 'onaccess)
                    (list (row 'ok (msg (G_ "Files are scanned as they are opened"))
                               (msg (G_ "clamonacc is switched on"))))
                    '())
                (list (cond ((on? c 'clamtk)
                             (row 'ok (msg (G_ "ClamTk is installed")) (msg (G_ "A program to scan with, and to set up scheduled scans"))))
                            ((on? c 'clamui)
                             (row 'ok (msg (G_ "ClamUI is installed")) (msg (G_ "A program to scan with, and to set up scheduled scans"))))
                            (else
                             (row 'advice (msg (G_ "A program to scan with"))
                                  (msg (G_ "None is installed, so files and folders can only be scanned with commands"))
                                  (fix 'gui n))))))
               '())
           (list (list 'note (msg (G_ "This shows that ClamAV is set up, not that the computer is free of harmful files. A scan that finds nothing means only that nothing it knows of was found.")))))))))
