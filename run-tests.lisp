(progn
  (load "t/crypto-provider-check.lisp")
  (funcall (find-symbol "TEST-SYSTEM" "ASDF") "cl-tls-kit"))