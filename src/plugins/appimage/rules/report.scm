;; SPDX-License-Identifier: GPL-3.0-only
;; AppImages: the report on the collection ("gaudit-orchestrator appimage quick").
;;
;; Evaluated by gaudit-engine in (ice-9 sandbox): pure bindings only, no I/O.
;; The input is data, never code:
;;
;;   (input (system ...) (level "...")
;;          (collection (ai-state (status "ok"|"missing-library"|"not-built"|"error"))
;;                      (ai-file (where "...") (name "...") (type 1|2) (size N) (touched N)
;;                               (built N) (built-status 0|1|2|3) (compression N)
;;                               (update-state 0|1|2) (update-kind "...") (update "...")
;;                               (signed 0|1|2) (key 0|1|2) (stem "...")) ...
;;                      (ai-end (files N) (skipped N) (more 0|1) (now N))))
;;
;; An AppImage is one file that nothing updates and nothing checks, with its
;; own copies of its libraries, running with all the user's rights.
;; A "big warning" for every one would only be noise, so the
;; report says how old each is, by the time inside the file (never its
;; modification time, which copying changes), as facts and a way out:
;;
;;   under six months   a fact on the row
;;   from six months    a recommendation: a new version should have come, since
;;                      the programs it is built on tend to keep a six-month
;;                      cycle
;;   from a year        a warning: two such cycles have passed with nothing
;;                      new, so the program seems abandoned
;;
;; What is known is the age of this copy, not of the project: without the
;; network or a known source, an abandoned project cannot be told from an
;; old copy of a living one, and the text says both. A newer version at a
;; known source, which warns before six months, waits for a table of such
;; sources. The file's own update information is said as a fact; the program
;; never runs it. Two more things are said of every AppImage of type 2, as warnings
;; whatever the age and however common: no signature (nothing
;; shows who made the file) and no update information (no tool can update it for
;; you). A signature that is there is said as a fact, and is not checked: the
;; specification (a 2016 draft) says too little to check it. Texts are English msgids in the plugin's own text domain
;; (G_, and N_ for a singular and plural pair).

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

;; The wiki page of the problem each group is about, by the group's title.
(define wiki-pages
  (list (cons "AppImages That Seem Abandoned" "AppImage-Outdated")
        (cons "AppImages Overdue for an Update" "AppImage-Outdated")
        (cons "Older Copies Left Behind" "AppImage-Older-Copies")
        (cons "AppImages With an Unknown Age" "AppImage-Age-Not-Known")
        (cons "AppImages Without a Signature" "AppImage-Signatures")
        (cons "AppImages Without Update Information" "AppImage-Update-Information")
        (cons "Recent AppImages" "AppImage")
        (cons "Checking AppImages" "Software-That-Is-Missing")))

(define (section title description . extra)
  ;; extra: (summary MSG), Home's subtitle while all in it is fine, or #f.
  (append (list 'section (list 'title (msg title)) (list 'description (msg description)))
          (let ((page (assoc title wiki-pages)))
            (if page (list (list 'more (cdr page))) '()))
          (keep (lambda (x) x) extra)))

(define day (* 24 60 60))

;; The two limits, in days: six months, and a year (see above).
(define overdue-days 183)
(define abandoned-days 365)

(define (age-days f now)
  (quotient (- now (field f 'built)) day))

(define (known-age? f) (= (field f 'built-status) 0))

;; A month is 30.4 days, so a file of 183 days is six months and one of 365 days
;; is twelve: what is said agrees with where the limits fall.
(define (months-ago days)
  (let ((months (quotient (* days 10) 304)))
    (if (< months 1)
        (msg (G_ "less than a month ago"))
        (msgn (N_ "{n} month ago" "{n} months ago") months (list 'n months)))))

(define (cap m) (list 'upcase m))

(define (join-msgs parts)
  (cond ((null? parts) (msg (G_ "Found in a known place")))
        ((null? (cdr parts)) (cap (car parts)))
        (else (cons 'join (cons (cap (car parts)) (cdr parts))))))

(define (update-fact f)
  (cond ((= (field f 'update-state) 1)
         (let ((kind (field f 'update-kind)))
           (cond ((equal? kind "gh-releases-zsync")
                  (msg (G_ "its update information points to GitHub releases")))
                 ((equal? kind "pling-v1-zsync")
                  (msg (G_ "its update information points to AppImageHub")))
                 ((equal? kind "zsync")
                  (msg (G_ "its update information points to a web address")))
                 (else
                  (msg (G_ "it has update information of a kind this program does not know"))))))
        ((= (field f 'update-state) 2)
         (msg (G_ "it has update information this program cannot read")))
        (else #f)))

;; What the file's own desktop entry calls it, "Servicebus Browser 1.3.1": a name
;; and a version as the file says them, shown as plain text.
(define (identity-fact f)
  (let ((name (field f 'app-name)) (version (field f 'app-version)))
    (and name (not (equal? name ""))
         (list 'text (if (and version (not (equal? version "")))
                         (string-append name " " version)
                         name)))))

;; An Electron app names GitHub as the source of its own updates (resources/app-update.yml).
(define (own-source-fact f)
  (let ((owner (field f 'gh-owner)))
    (and owner (not (equal? owner ""))
         (msg (G_ "it names GitHub as the source of its own updates")))))

(define (signature-fact f)
  (and (= (field f 'type) 2) (= (field f 'signed) 1)
       (msg (G_ "it has a signature, which this program does not check"))))

(define (why-unknown f)
  (let ((s (field f 'built-status)))
    (cond ((= s 1) (msg (G_ "the file has no build date")))
          ((= s 2) (msg (G_ "it is packed in a way this program does not read")))
          (else (msg (G_ "its build date could not be read"))))))

(define (file-row entry now)
  (let* ((n (car entry)) (f (cdr entry))
         (where (list 'text (field f 'where)))
         (upd (update-fact f)))
    (cond
     ((not (known-age? f))
      (row 'unknown (list 'text (field f 'name))
           (join-msgs (keep (lambda (x) x) (list where (identity-fact f) (why-unknown f) upd (signature-fact f))))))
     (else
      (let* ((days (age-days f now))
             (built (msg (G_ "built {when}") (list 'when (months-ago days)))))
        (cond
         ((>= days abandoned-days)
          (row 'warning (list 'text (field f 'name))
               (join-msgs (keep (lambda (x) x)
                                (list where (identity-fact f) built (msg (G_ "nothing newer is known here")) upd
                                      (signature-fact f))))
               (list 'fix 'outdated (list 'item n))))
         ((>= days overdue-days)
          (row 'advice (list 'text (field f 'name))
               (join-msgs (keep (lambda (x) x)
                                (list where (identity-fact f) built (msg (G_ "an update should be out by now")) upd
                                      (signature-fact f))))
               (list 'fix 'outdated (list 'item n))))
         (else
          (row 'ok (list 'text (field f 'name))
               (join-msgs (keep (lambda (x) x) (list where (identity-fact f) built upd (signature-fact f))))))))))))

;; An older copy of what looks like the same program (the same stem: the name
;; without versions, architecture and git hashes), when a newer one is on this
;; computer: the old one is easy to start by mistake. Found
;; from what is here, never a table of programs; it is a guess from the name, and
;; the text says "looks like". The newest copy, if it is newer by at least a day.
(define (newer-sibling entry files)
  (let ((f (cdr entry)))
    (and (known-age? f) (not (equal? (field f 'stem) ""))
         (let loop ((rest files) (best #f))
           (cond ((null? rest)
                  (and best (>= (- (field (cdr best) 'built) (field f 'built)) day) best))
                 ((and (equal? (field (cdr (car rest)) 'stem) (field f 'stem))
                       (known-age? (cdr (car rest)))
                       (or (not best) (> (field (cdr (car rest)) 'built) (field (cdr best) 'built))))
                  (loop (cdr rest) (car rest)))
                 (else (loop (cdr rest) best)))))))

(define (older-row entry files now)
  (let* ((n (car entry)) (f (cdr entry)) (nf (cdr (newer-sibling entry files)))
         (days (age-days f now))
         (upd (update-fact f)))
    (row 'advice (list 'text (field f 'name))
         (join-msgs
          (keep (lambda (x) x)
                (list (list 'text (field f 'where)) (identity-fact f)
                      (msg (G_ "built {when}") (list 'when (months-ago days)))
                      (msg (G_ "a newer copy is {name} in {where}")
                           (list 'name (list 'text (field nf 'name)))
                           (list 'where (list 'text (field nf 'where))))
                      upd (signature-fact f))))
         (list 'fix 'older (list 'item n)))))

(define (built-fragment f now)
  (and (known-age? f)
       (msg (G_ "built {when}") (list 'when (months-ago (age-days f now))))))

(define (unsigned-row entry now)
  (let ((n (car entry)) (f (cdr entry)))
    (row 'warning (list 'text (field f 'name))
         (join-msgs (keep (lambda (x) x)
                          (list (list 'text (field f 'where)) (identity-fact f) (built-fragment f now)
                                (msg (G_ "it has no signature, so nothing shows who made it")))))
         (list 'fix 'unsigned (list 'item n)))))

(define (no-update-row entry now)
  (let ((n (car entry)) (f (cdr entry)))
    (row 'warning (list 'text (field f 'name))
         (join-msgs (keep (lambda (x) x)
                          (list (list 'text (field f 'where)) (identity-fact f) (built-fragment f now)
                                (msg (G_ "it has no update information, so no tool can update it"))
                                (own-source-fact f))))
         (list 'fix 'noupdate (list 'item n)))))

(define what
  (G_ "The program looks for AppImages in the places they are usually kept, reads when each was built, and says which are old. It never runs one."))
(define why
  (G_ "An AppImage is a single file that nothing updates and nothing checks for you, and it runs with all your rights. The older it is, the more fixes it has missed."))

(define (report input)
  (let* ((entries (numbered (section-of input 'collection)))
         (state (first-with 'ai-state entries))
         (status (if state (field state 'status) "error"))
         (end (first-with 'ai-end entries))
         (now (if end (field end 'now) 0))
         (files (keep (lambda (e) (eq? (car (cdr e)) 'ai-file)) entries)))
    (cond
     ((not (equal? status "ok"))
      (append
       (list (list 'report (list 'verdict 'unknown)
                   (list 'title (msg (G_ "The AppImages could not be checked")))
                   (list 'description (msg what))
                   (list 'lead
                         (if (equal? status "missing-library")
                             (msg (G_ "A library the program reads AppImages with, libzstd or zlib, is not installed."))
                             (msg (G_ "Nothing is known about the AppImages."))))))
       (if (equal? status "missing-library")
           (list (section (G_ "Checking AppImages") (G_ "What the program needs to look at the AppImages.")
                          #f)
                 (row 'unknown (msg (G_ "Software needed to check AppImages is missing"))
                      (msg (G_ "libzstd and zlib, the libraries the program reads them with"))))
           '())))
     ((null? files)
      (list (list 'report (list 'verdict 'ok)
                  (list 'title (msg (G_ "No AppImages found")))
                  (list 'description (msg what))
                  (list 'lead (msg (G_ "There are no AppImages in the places the program looks.")))
                  (list 'applies 0))))
     (else
      (let* ((older (keep (lambda (e) (newer-sibling e files)) files))
             (abandoned (keep (lambda (e) (and (known-age? (cdr e)) (not (memq e older))
                                               (>= (age-days (cdr e) now) abandoned-days)))
                              files))
             (overdue (keep (lambda (e) (and (known-age? (cdr e)) (not (memq e older))
                                             (>= (age-days (cdr e) now) overdue-days)
                                             (not (memq e abandoned))))
                            files))
             (unknown (keep (lambda (e) (not (known-age? (cdr e)))) files))
             (recent (keep (lambda (e) (and (not (memq e abandoned)) (not (memq e overdue))
                                            (not (memq e unknown)) (not (memq e older))))
                           files))
             (group (lambda (title description entries . extra)
                      (if (null? entries)
                          '()
                          (cons (apply section title description extra)
                                (map (lambda (e) (if (memq e older) (older-row e files now) (file-row e now)))
                                     entries)))))
             (current (keep (lambda (e) (= (field (cdr e) 'type) 2)) files))
             (unsigned (keep (lambda (e) (= (field (cdr e) 'signed) 0)) current))
             (no-update (keep (lambda (e) (= (field (cdr e) 'update-state) 0)) current))
             (n (length files)))
        (append
         (list (list 'report
                     (list 'verdict (cond ((or (pair? abandoned) (pair? unsigned) (pair? no-update)) 'warning)
                                         ((pair? unknown) 'unknown)
                                         (else 'ok)))
                     (list 'title
                           (cond ((pair? abandoned)
                                  (msgn (N_ "{n} AppImage seems abandoned" "{n} AppImages seem abandoned")
                                        (length abandoned) (list 'n (length abandoned))))
                                 ((pair? unsigned)
                                  (msgn (N_ "{n} AppImage has no signature" "{n} AppImages have no signature")
                                        (length unsigned) (list 'n (length unsigned))))
                                 ((pair? no-update)
                                  (msgn (N_ "{n} AppImage has no update information"
                                            "{n} AppImages have no update information")
                                        (length no-update) (list 'n (length no-update))))

                                 ((pair? overdue)
                                  (msgn (N_ "{n} AppImage is overdue for an update"
                                            "{n} AppImages are overdue for an update")
                                        (length overdue) (list 'n (length overdue))))
                                 ((pair? older)
                                  (msgn (N_ "{n} AppImage looks like an older copy left behind"
                                            "{n} AppImages look like older copies left behind")
                                        (length older) (list 'n (length older))))
                                 ((pair? unknown)
                                  (msgn (N_ "The age of {n} AppImage is not known"
                                            "The age of {n} AppImages is not known")
                                        (length unknown) (list 'n (length unknown))))
                                 (else
                                  (msgn (N_ "{n} AppImage found" "{n} AppImages found") n (list 'n n)))))
                     (list 'description (msg what))
                     (list 'lead (msg (G_ "Each AppImage is listed by its age. One with no [[signature|Glossary#signature]] or no update information is listed under that as well.")))))
         (list (list 'note (msg why) (list 'more "AppImage")))
         (group (G_ "AppImages That Seem Abandoned")
                (G_ "Built a year ago or more, with nothing newer known here. The program may be abandoned. It may also be an old copy of a program that is still maintained.")
                abandoned)
         (group (G_ "AppImages Overdue for an Update")
                (G_ "Built six months ago or more. The programs an AppImage is made from tend to release about every six months, so a new version should be out.")
                overdue)
         (group (G_ "Older Copies Left Behind")
                (G_ "AppImages that look like older copies of a program with a newer copy on this computer. It is easy to start the old one by mistake.")
                older)
         (group (G_ "AppImages With an Unknown Age")
                (G_ "AppImages whose build date the program could not read.")
                unknown)
         (let ((g (lambda (title description entries rowfn)
                    (if (null? entries)
                        '()
                        (cons (section title description)
                              (map (lambda (e) (rowfn e now)) entries))))))
           (append
            (g (G_ "AppImages Without a Signature")
               (G_ "AppImages with no [[signature|Glossary#signature]]. Nothing then shows who made the file, or that it is unchanged since it was made. A signature that is there is not checked by the program.")
               unsigned unsigned-row)
            (g (G_ "AppImages Without Update Information")
               (G_ "AppImages with no update information. No tool can then update them for you.")
               no-update no-update-row)))
         (group (G_ "Recent AppImages")
                (G_ "Built within the last six months.")
                recent
                (list 'summary (msgn (N_ "{n} AppImage was built within six months"
                                         "{n} AppImages were built within six months")
                                     (length recent) (list 'n (length recent)))))
         (if (and end (> (field end 'skipped) 0))
             (list (list 'note (msgn (N_ "{n} file looked like an AppImage but could not be read."
                                         "{n} files looked like AppImages but could not be read.")
                                     (field end 'skipped) (list 'n (field end 'skipped)))))
             '())
         (if (and end (= (field end 'more) 1))
             (list (list 'note (msg (G_ "There were more than can be listed; the first are shown."))))
             '())
         (list (list 'note (msg (G_ "The program looks in ~/Applications, ~/.local/bin, ~/Downloads and /opt. An AppImage kept anywhere else is not found."))))))))))
