;; SPDX-License-Identifier: GPL-3.0-only
;; Flatpak: the report on the collection ("gaudit-orchestrator flatpak quick").
;;
;; Evaluated by gaudit-engine in (ice-9 sandbox): pure bindings only, no I/O.
;; The input is data, never code:
;;
;;   (input (system ...) (level "...")
;;          (collection (fp-state (status "ok"|"none"|"missing-library"|"not-built"|"error"))
;;                      (fp-app (id "...") (name "...") (where "system"|"user") (eol 0|1)
;;                              (home 0|1|2) (host 0|1|2) (x11 0|1) (devall 0|1) (bus 0|1)
;;                              (escape 0|1) (extra 0|1) (verified 0|1|2) (deployed N) (offered 0|1|2)) ...
;;                      (fp-left (id "...") (arch "...") (branch "...") (where "system"|"user")
;;                               (kind "base"|"sdk"|"sdk-ext"|"runtime") (eol 0|1) (built N)) ...
;;                      (fp-stale (id "...") (arch "...") (branch "...") (where "system"|"user")
;;                                (origin "...") (other "...") (used 0|1)) ...
;;                      (fp-updates (pending N) (known 0|1) (system-refs N) (user-refs N) (changed-days N))
;;                      (fp-auto (user 0|1|2|3) (user-profile "...") (system 0|1|2|3) (system-profile "...")
;;                               (other 0|1) (tool "..."))
;;                      (fp-end (apps N) (eol-apps N) (eol-unused N) (eol-pinned N) (more 0|1))))
;;
;; Only facts that can be read locally, said as who can reach what:
;; never how well an app is made, or whether its developers
;; are still at it. A way out of the sandbox, the whole bus, an
;; end-of-life runtime or an app no longer offered is a warning; so is
;; wide access (the whole home folder or the computer, to read or change,
;; X11 without Wayland, every device) by an app Flathub has not verified,
;; which is a recommendation when it has;
;; extra data and whether Flathub has verified the publisher are facts on
;; the row only. Texts are English msgids in the
;; plugin's own text domain (G_, and N_ for a singular and plural pair).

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

(define (first-entry head entries)
  (cond ((null? entries) #f)
        ((eq? (car (cdar entries)) head) (car entries))
        (else (first-entry head (cdr entries)))))

(define (first-with head entries)
  (cond ((null? entries) #f)
        ((eq? (car (cdar entries)) head) (cdar entries))
        (else (first-with head (cdr entries)))))

(define (msg text . args) (cons 'msg (cons text args)))
(define (msgn forms n . args) (cons 'msgn (append forms (cons n args))))

(define (row verdict title subtitle . more)
  (append (list 'row (list 'verdict verdict) (list 'title title) (list 'subtitle subtitle)) more))

;; The wiki page of the problem each group is about, by the group's title:
;; one page per kind of problem, shared by the plugins that have it.
(define wiki-pages
  (list (cons "Kept Up to Date" "Automatic-Updates")
        (cons "Apps in a Sandbox" "What-a-Sandbox-Lets-Through")
        (cons "Apps With Wide Access" "What-a-Sandbox-Lets-Through")
        (cons "Apps Without Updates" "Software-That-Lost-Its-Source-of-Updates")
        (cons "Runtimes Without Updates" "Software-That-Lost-Its-Source-of-Updates")
        (cons "Left Behind" "Left-Behind")
        (cons "Checking Flatpak" "Software-That-Is-Missing")))

(define (section title description . extra)
  ;; extra: (summary MSG), Home's subtitle while all in it is fine, or #f.
  (append (list 'section (list 'title (msg title)) (list 'description (msg description)))
          (let ((page (assoc title wiki-pages)))
            (if page (list (list 'more (cdr page))) '()))
          (keep (lambda (x) x) extra)))

(define (on? a key) (= (field a key) 1))
;; home and host: 0 none, 1 to read, 2 to read and change.
(define (reads? a key) (> (field a key) 0))
(define (changes? a key) (= (field a key) 2))

;; The reaches that make it a warning, and those that make it a recommendation;
;; extra data and verification are facts on the row, nothing more.
;; A warning: a way out of the sandbox, or the whole bus; and files to
;; change in the whole home folder or anywhere when Flathub has not
;; verified who publishes it, or that is not known. The
;; threat is the app taken over, so defense in depth: one that may change
;; every file, the ones that start programs at login included, is a way
;; out, and someone other than its developer publishing it is one more
;; who can change what runs. Verified, it is a recommendation: an app not
;; adapted to Flatpak's portals asks for the files as a matter of course.
;; Both are facts the row says; nothing here is a likelihood.
(define (writes-wide? a) (or (changes? a 'host) (changes? a 'home)))
(define (verified? a) (= (field a 'verified) 1))
;; The same holds for every wide reach an app taken over could misuse:
;; reading the whole home folder or the computer, X11
;; without Wayland (keys typed elsewhere), every device (cameras,
;; microphones). Each is a recommendation when verified, and a warning when
;; not, or not known.
(define (wide? a) (or (reads? a 'home) (reads? a 'host) (on? a 'x11) (on? a 'devall)))
(define (serious? a) (or (on? a 'escape) (on? a 'bus) (and (wide? a) (not (verified? a)))))
;; No longer offered by its source: it gets no updates.
(define (gone? a) (= (field a 'offered) 0))
(define (minor? a) (or (reads? a 'home) (reads? a 'host) (on? a 'x11) (on? a 'devall)))

;; Each fact twice: to start a subtitle (a capital) and to follow " · ".
(define (facts a)
  (append
   (if (on? a 'escape) (list (msg (G_ "may leave its sandbox"))) '())
   (if (on? a 'bus) (list (msg (G_ "may use the whole session or system bus"))) '())
   (cond ((changes? a 'host) (list (msg (G_ "may read and change every file you can"))))
         ((reads? a 'host) (list (msg (G_ "may read every file you can"))))
         (else '()))
   (cond ((reads? a 'host) '())  ; the home folder is part of it
         ((changes? a 'home) (list (msg (G_ "may read and change your whole home folder"))))
         ((reads? a 'home) (list (msg (G_ "may read your whole home folder"))))
         (else '()))
   (if (on? a 'devall) (list (msg (G_ "may use every device"))) '())
   (if (on? a 'x11) (list (msg (G_ "uses X11 without Wayland"))) '())
   (if (gone? a) (list (msg (G_ "no longer offered by its source, so it gets no updates"))) '())
   (if (on? a 'eol) (list (msg (G_ "no longer gets security updates"))) '())
   (if (on? a 'extra) (list (msg (G_ "its program comes from the vendor"))) '())
   (cond ((= (field a 'verified) 0) (list (msg (G_ "not verified by Flathub"))))
         ;; Said only where it decides the warning.
         ((and (= (field a 'verified) 2) (wide? a))
          (list (msg (G_ "not known whether Flathub has verified who publishes it"))))
         (else '()))))

;; A fragment is kept once, in lower case; the one that comes first gets its
;; capital from the GUI, after the translation (an `upcase` message).
(define (cap m) (list 'upcase m))

(define (join-msgs parts)
  (cond ((null? parts) (msg (G_ "Stays within its sandbox")))
        ((null? (cdr parts)) (cap (car parts)))
        (else (cons 'join (cons (cap (car parts)) (cdr parts))))))

(define (app-row entry)
  (let* ((n (car entry)) (a (cdr entry))
         (verdict (cond ((or (serious? a) (on? a 'eol) (gone? a)) 'warning)
                        ((minor? a) 'advice)
                        (else 'ok)))
         (fix (cond ((serious? a) 'reach)
                    ((gone? a) 'gone)
                    ((on? a 'eol) 'eol)
                    ((minor? a) 'reach)
                    (else #f))))
    (apply row verdict (list 'text (field a 'name)) (join-msgs (facts a))
           (if fix (list (list 'fix fix (list 'item n))) '()))))

;; The apps that stay within their sandbox, as one row: how many, and at
;; most three named, then how many more.
(define (within-row within)
  (let* ((n (length within))
         (names (map (lambda (e) (list 'text (field (cdr e) 'name))) within))
         (named (let take ((l names) (k 3)) (if (or (null? l) (= k 0)) '() (cons (car l) (take (cdr l) (- k 1))))))
         (rest (- n (length named))))
    (row 'ok
         (msgn (N_ "{n} app stays within its sandbox" "{n} apps stay within their sandbox") n (list 'n n))
         (cons 'join (append named
                             (if (> rest 0)
                                 (list (msgn (N_ "and {n} more" "and {n} more") rest (list 'n rest)))
                                 '()))))))

;; A runtime or extension its source no longer offers gets no updates (GL extensions installed from gnome-nightly): a warning while
;; an app runs on it or on what it extends, also on Home; a recommendation
;; otherwise.
(define (stale-row entry)
  (let* ((n (car entry)) (st (cdr entry))
         (origin (list 'origin (field st 'origin)))
         (gone (msg (G_ "No longer offered by {origin}, so it gets no updates") origin))
         (where (if (equal? (field st 'other) "")
                    (msg (G_ "no other source set up offers it"))
                    (msg (G_ "{other} offers it") (list 'other (field st 'other)))))
         (text (list 'join gone where)))
    (row (if (on? st 'used) 'warning 'advice)
         (list 'text (string-append (field st 'id) " " (field st 'branch)))
         (if (on? st 'used)
             text
             (list 'join gone where (msg (G_ "no app uses it now"))))
         (list 'fix 'stale (list 'item n)))))

;; Kept up to date. What updates the apps: the
;; program's own timers, another unit running flatpak update, or GNOME
;; Software or Discover with Flatpak support (said as such, its settings
;; not read). Nothing for an installation that has apps is a
;; recommendation; updates waiting while nothing has been installed or
;; updated for more than two weeks is a warning, also on Home, whatever
;; is set up, since that is the effect not taking place.
(define stale-days 14)

(define (profile-msg id)
  (cond ((equal? id "daily") (msg (G_ "every day")))
        ((equal? id "2days") (msg (G_ "about every two days")))
        ((equal? id "weekly") (msg (G_ "every week")))
        (else (msg (G_ "about every two weeks")))))

;; Every installation that has apps has something to update it.
(define (covered? au up)
  (let* ((user-refs (if up (field up 'user-refs) 0))
         (system-refs (if up (field up 'system-refs) 0))
         (tool (field au 'tool))
         (other (on? au 'other))
         (any (or other (not (equal? tool "")))))
    (and (> (+ user-refs system-refs) 0)
         (or (= user-refs 0) (= (field au 'user) 1) any)
         (or (= system-refs 0) (= (field au 'system) 1) any))))

;; What updates them, said on Home's check mark, as Snap's row says it.
(define (updated-by au up)
  (let ((system-refs (if up (field up 'system-refs) 0)))
    (cond ((and (> system-refs 0) (= (field au 'system) 1))
           (msg (G_ "Updated automatically by the program's own timer, {when}")
                (list 'when (profile-msg (field au 'system-profile)))))
          ((= (field au 'user) 1)
           (msg (G_ "Updated automatically by the program's own timer, {when}")
                (list 'when (profile-msg (field au 'user-profile)))))
          ((on? au 'other) (msg (G_ "Updated automatically by a timer set up on this computer")))
          ((equal? (field au 'tool) "discover") (msg (G_ "Updated automatically by Discover, while it runs")))
          (else (msg (G_ "Updated automatically by GNOME Software, while it runs"))))))

(define (auto-rows au up n)
  (let* ((user-refs (if up (field up 'user-refs) 0))
         (system-refs (if up (field up 'system-refs) 0))
         (tool (field au 'tool))
         (other (on? au 'other))
         (covered-user (or (= user-refs 0) (= (field au 'user) 1) other (not (equal? tool ""))))
         (covered-system (or (= system-refs 0) (= (field au 'system) 1) other (not (equal? tool ""))))
         (fix (list 'fix 'auto (list 'item n))))
    (append
     (if (= (field au 'system) 1)
         (list (row 'ok (msg (G_ "Apps installed for all users are updated automatically"))
                    (msg (G_ "By the program's own timer, {when}") (list 'when (profile-msg (field au 'system-profile))))
                    fix))
         '())
     (if (= (field au 'user) 1)
         (list (row 'ok (msg (G_ "Apps installed for you only are updated automatically"))
                    (msg (G_ "By the program's own timer, {when}") (list 'when (profile-msg (field au 'user-profile))))
                    fix))
         '())
     (if (or (= (field au 'system) 2) (= (field au 'user) 2))
         (list (row 'advice (msg (G_ "The program's timer is switched off"))
                    (msg (G_ "Its files are there, but nothing starts it")) fix))
         '())
     (if other
         (list (row 'ok (msg (G_ "Another timer updates the apps"))
                    (msg (G_ "A service set up on this computer runs flatpak update"))))
         '())
     (if (not (equal? tool ""))
         (list (row 'ok (msg (G_ "An app store can update them"))
                    (if (equal? tool "discover")
                        (msg (G_ "Discover updates Flatpak apps while it runs, as it is set up there"))
                        (msg (G_ "GNOME Software updates Flatpak apps while it runs, as it is set up there")))))
         '())
     (if (and covered-user covered-system)
         '()
         ;; Named by the installation it is about, so it never reads as
         ;; contradicting a row above that one is covered.
         (list (cond ((and (not covered-user) (not covered-system))
                      (row 'advice (msg (G_ "Nothing updates the Flatpak apps automatically"))
                           (msg (G_ "Neither the apps installed for you only nor those for all users: they are as new as the last time someone updated them"))
                           fix))
                     ((not covered-user)
                      (row 'advice (msg (G_ "Apps installed for you only are not updated automatically"))
                           (msg (G_ "They are as new as the last time you updated them")) fix))
                     (else
                      (row 'advice (msg (G_ "Apps installed for all users are not updated automatically"))
                           (msg (G_ "They are as new as the last time someone updated them")) fix))))))))

(define (waiting-row up fix)
  (let ((pending (field up 'pending)) (days (field up 'changed-days)))
    (cond ((not (on? up 'known))
           (row 'unknown (msg (G_ "Whether updates are waiting is not known"))
                (msg (G_ "Flatpak has no list from its sources yet"))))
          ((= pending 0)
           (row 'ok (msg (G_ "No updates were waiting"))
                (msg (G_ "When Flatpak last looked for them"))))
          ((> days stale-days)
           (apply row 'warning (msgn (N_ "{n} update is waiting" "{n} updates are waiting") pending (list 'n pending))
                  (msg (G_ "Nothing has been installed or updated for {days} days") (list 'days days))
                  fix))
          (else
           (row 'ok (msgn (N_ "{n} update is waiting" "{n} updates are waiting") pending (list 'n pending))
                (msg (G_ "When Flatpak last looked for them")))))))

;; What no installed app runs on: a recommendation each,
;; never a warning, since nothing runs from it; often left from building or
;; trying an app.
(define (left-what l)
  (let ((kind (field l 'kind)) (built (field l 'built)))
    (cond ((and (equal? kind "base") (> built 0))
           (msgn (N_ "Used to build apps · {n} installed app was built on it, and does not need it to run"
                     "Used to build apps · {n} installed apps were built on it, and do not need it to run")
                 built (list 'n built)))
          ((equal? kind "base") (msg (G_ "Used to build apps · no installed app was built on it")))
          ((equal? kind "sdk") (msg (G_ "Used to build apps · no installed app runs on it")))
          ((equal? kind "sdk-ext") (msg (G_ "Adds to an SDK for building apps · no installed app runs on that SDK")))
          (else (msg (G_ "No installed app runs on it"))))))

(define (left-row entry)
  (let* ((n (car entry)) (l (cdr entry))
         (what (left-what l)))
    (row 'advice (list 'text (string-append (field l 'id) " " (field l 'branch)))
         (if (on? l 'eol)
             (list 'join what (msg (G_ "no longer gets security updates")))
             what)
         (list 'fix 'left (list 'item n)))))

;; The same on every report, an empty one too; why it is empty is its lead.
(define what-it-does
  (msg (G_ "The program reads what each Flatpak app may reach, from its own permissions and the settings that change them, and whether the apps and their [[runtimes|Glossary#runtime]] still get updates. It says nothing about how well an app is made.")))

(define (report input)
  (let* ((entries (numbered (section-of input 'collection)))
         (state (first-with 'fp-state entries))
         (status (if state (field state 'status) "error"))
         (end (first-with 'fp-end entries))
         (apps (keep (lambda (e) (eq? (car (cdr e)) 'fp-app)) entries))
         (left (keep (lambda (e) (eq? (car (cdr e)) 'fp-left)) entries))
         (stale (keep (lambda (e) (eq? (car (cdr e)) 'fp-stale)) entries))
         (stale-used (keep (lambda (e) (on? (cdr e) 'used)) stale))
         (up-entry (first-entry 'fp-updates entries))
         (up (and up-entry (cdr up-entry)))
         (au-entry (first-entry 'fp-auto entries))
         (overdue (and up (on? up 'known) (> (field up 'pending) 0) (> (field up 'changed-days) stale-days)))
         (serious (keep (lambda (e) (serious? (cdr e))) apps))
         (eol (keep (lambda (e) (or (on? (cdr e) 'eol) (gone? (cdr e)))) apps))
         (gone (keep (lambda (e) (gone? (cdr e))) apps)))
    (cond
     ((equal? status "none")
      ;; Nothing to say: no group on Home either.
      (list (list 'report (list 'verdict 'ok) (list 'title (msg (G_ "Flatpak is not installed")))
                  (list 'description what-it-does)
                  (list 'lead (msg (G_ "There are no Flatpak apps on this computer.")))
                  (list 'applies 0))))
     ((not (equal? status "ok"))
      (append
       (list (list 'report (list 'verdict 'unknown) (list 'title (msg (G_ "The Flatpak apps could not be checked")))
                   (list 'description what-it-does)
                   (list 'lead
                         (if (equal? status "missing-library")
                             (msg (G_ "The library the program reads Flatpak with, libflatpak0, is not installed."))
                             (msg (G_ "Nothing is known about the Flatpak apps."))))))
       (if (equal? status "missing-library")
           (list (section (G_ "Checking Flatpak") (G_ "What the program needs to look at the Flatpak apps."))
                 (row 'unknown (msg (G_ "Software needed to check Flatpak apps is missing"))
                      (msg (G_ "libflatpak0, the library the program reads Flatpak with"))
                      (list 'fix 'library (list 'item 0))))
           '())))
     (else
      (append
       (list (list 'report
                   (list 'verdict (cond ((or (pair? serious) (pair? eol) (pair? stale-used) overdue) 'warning) (else 'ok)))
                   (list 'title (cond ((pair? serious)
                                       (msgn (N_ "{n} app may reach beyond its sandbox"
                                                 "{n} apps may reach beyond their sandbox")
                                             (length serious) (list 'n (length serious))))
                                      ((pair? eol)
                                       (msgn (N_ "{n} app no longer gets security updates"
                                                 "{n} apps no longer get security updates")
                                             (length eol) (list 'n (length eol))))
                                      (overdue
                                       (msgn (N_ "{n} update has waited for more than two weeks"
                                                 "{n} updates have waited for more than two weeks")
                                             (field up 'pending) (list 'n (field up 'pending))))
                                      ((pair? stale-used)
                                       (msgn (N_ "{n} runtime the apps use gets no updates"
                                                 "{n} runtimes the apps use get no updates")
                                             (length stale-used) (list 'n (length stale-used))))
                                      (else (msg (G_ "No app reaches far beyond its sandbox")))))
                   (list 'description what-it-does)
                     (list 'lead (msg (G_ "What keeps the apps up to date comes first. Then each app is listed once, under the most serious thing found about it.")))))
       (list (list 'note (msg (G_ "Flatpak runs each app in a [[sandbox|Glossary#sandbox]], so a flaw in an app reaches only what the sandbox lets through. That holds only while the permissions stay narrow and the apps keep getting updates.")) (list 'more "Flatpak")))
       ;; One group per question, each one row on Home (rows summed over several groups were hard to make sense of). Each
       ;; app in one group only, the heaviest it has; its row says all of it.
       (if (or up au-entry)
           (append
            (list (section (G_ "Kept Up to Date")
                           (G_ "What updates the Flatpak apps, and what was waiting the last time Flatpak looked for updates.")
                           (and au-entry up (covered? (cdr au-entry) up)
                                (list 'summary (updated-by (cdr au-entry) up)))))
            (if up (list (waiting-row up (if au-entry (list (list 'fix 'auto (list 'item (car au-entry)))) '()))) '())
            (if au-entry (auto-rows (cdr au-entry) up (car au-entry)) '()))
           '())
       (let* ((leaves (keep (lambda (e) (or (on? (cdr e) 'escape) (on? (cdr e) 'bus))) apps))
              (rest1 (keep (lambda (e) (not (memq e leaves))) apps))
              (no-updates (keep (lambda (e) (or (on? (cdr e) 'eol) (gone? (cdr e)))) rest1))
              (rest2 (keep (lambda (e) (not (memq e no-updates))) rest1))
              (wide (keep (lambda (e) (wide? (cdr e))) rest2))
              (within (keep (lambda (e) (not (memq e wide))) rest2))
              ;; Those that may leave their sandbox a row each, with their fix;
              ;; those that stay within it one row together, which hides
              ;; nothing that is not in order. The chevron in the header
              ;; leads to a page with all of them.
              (sandbox
               (if (and (null? leaves) (null? within))
                   '()
                   (cons (section (G_ "Apps in a Sandbox")
                                  (G_ "Apps that may leave their [[sandbox|Glossary#sandbox]] one by one, and those that stay within it counted together.")
                                  (list 'summary (msgn (N_ "{n} app stays within its sandbox"
                                                           "{n} apps stay within their sandbox")
                                                       (length within) (list 'n (length within))))
                                  (list 'fix 'sandbox-all (list 'item (car (car apps)))))
                         (append (map app-row leaves)
                                 (if (null? within)
                                     '()
                                     (list (within-row within)))))))
              (group (lambda (title description entries . extra)
                       (if (null? entries)
                           '()
                           (cons (apply section title description extra) (map app-row entries))))))
         (append
          (if (null? apps)
              (list (section (G_ "Apps") (G_ "Each app, and what it may reach beyond its [[sandbox|Glossary#sandbox]]."))
                    (row 'ok (msg (G_ "No apps are installed")) (msg (G_ "Only runtimes, if anything"))))
              '())
          sandbox
          (group (G_ "Apps Without Updates")
                 (G_ "Apps on a [[runtime|Glossary#runtime]] that no longer gets security updates, or that are no longer offered by their source.")
                 no-updates)
          (group (G_ "Apps With Wide Access")
                 (G_ "Your whole home folder or the computer, [[X11|Glossary#x11]] without Wayland, or every device. A warning when Flathub has not [[verified|Glossary#verified]] who publishes the app.")
                 wide)
          ))
       (let ((eol-unused (if end (field end 'eol-unused) 0))
             (eol-pinned (if end (field end 'eol-pinned) 0)))
         (if (or (pair? stale) (> eol-unused 0) (> eol-pinned 0))
             (append
              (list (section (G_ "Runtimes Without Updates")
                             (G_ "[[Runtimes|Glossary#runtime]] and their extensions (what apps run on) that get no updates: no longer offered by the source they were installed from, or at their [[end of life|Glossary#end-of-life]].")))
              (map stale-row stale)
              (if (> eol-unused 0)
                  (list (row 'warning (msgn (N_ "{n} unused outdated runtime can be removed"
                                                "{n} unused outdated runtimes can be removed")
                                            eol-unused (list 'n eol-unused))
                             (msg (G_ "At its end of life, and no app uses it · flatpak uninstall --unused removes it"))))
                  '())
              (if (> eol-pinned 0)
                  (list (row 'warning (msgn (N_ "{n} outdated runtime is kept but not used by any app"
                                                "{n} outdated runtimes are kept but not used by any app")
                                            eol-pinned (list 'n eol-pinned))
                             (msg (G_ "At its end of life, and pinned, so flatpak uninstall --unused keeps it"))))
                  '()))
             '()))
       (if (pair? left)
           (append
            (list (section (G_ "Left Behind")
                           (G_ "Not apps you use, but parts that came along when an app was installed, built or tried out, and that no installed app needs now. Flatpak's own cleanup does not always remove them.")))
            (map left-row left))
           '())
       (if (and end (= (field end 'more) 1))
           (list (list 'note (msg (G_ "There were more than can be listed; the first are shown."))))
           '())
       (if (or (pair? gone) (pair? stale))
           (list (list 'note (msg (G_ "Whether an app or a runtime is still offered is read from the list Flatpak kept the last time it looked for updates, never asked over the network."))))
           '())
       (list (list 'note (msg (G_ "What an app may reach is what it asked for, and what overrides add or take away. Whether it uses that is not seen from here.")))))))))
