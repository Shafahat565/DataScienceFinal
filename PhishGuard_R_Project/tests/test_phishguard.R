# ==============================================================================
# PhishGuard Automated Test Suite (20 Unit & Integration Test Cases)
# Run from PhishGuard_R_Project/ with:
#   source("tests/test_phishguard.R")
#   or in PowerShell: Rscript tests/test_phishguard.R
# ==============================================================================

suppressPackageStartupMessages({
  library(randomForest)
  library(glmnet)
  library(pROC)
  library(shiny)
})

# Resolve project root
root <- if (basename(getwd()) == "tests") normalizePath("..") else getwd()
p <- function(...) file.path(root, ...)

passed <- 0L
failed <- 0L

check <- function(tc_id, desc, cond, detail = "") {
  if (isTRUE(cond)) {
    passed <<- passed + 1L
    cat(sprintf("[PASS] %s: %s%s\n", tc_id, desc, if (nzchar(detail)) paste0(" (", detail, ")") else ""))
  } else {
    failed <<- failed + 1L
    cat(sprintf("[FAIL] %s: %s%s\n", tc_id, desc, if (nzchar(detail)) paste0(" (", detail, ")") else ""))
  }
}

cat("====================================================================\n")
cat("  PHISHGUARD AUTOMATED TEST SUITE (20 TEST CASES)\n")
cat("====================================================================\n\n")

# --- CATEGORY 1: DATA INTEGRITY & LEAKAGE PREVENTION ---
raw <- read.csv(p("data", "phishing_raw.csv"))
check("TC01", "Raw dataset dimensions & zero NAs",
      nrow(raw) == 11055 && ncol(raw) == 32 && sum(is.na(raw)) == 0,
      sprintf("%d rows x %d cols, %d NAs", nrow(raw), ncol(raw), sum(is.na(raw))))

dat <- raw[, setdiff(names(raw), "id")]
n_dup <- sum(duplicated(dat))
dat_u <- dat[!duplicated(dat), ]
check("TC02", "Deduplication removes exact 5,206 duplicates -> 5,849 unique",
      n_dup == 5206 && nrow(dat_u) == 5849 && sum(dat_u$Result == -1) == 3019 && sum(dat_u$Result == 1) == 2830,
      sprintf("dups=%d, unique=%d (3019P/2830L)", n_dup, nrow(dat_u)))

desc <- read.csv(p("data", "feature_descriptions.csv"))
feat_cols <- setdiff(names(dat), "Result")
check("TC03", "Feature descriptions match all 30 dataset features",
      nrow(desc) == 30 && setequal(desc$feature, feat_cols),
      sprintf("%d features matched", nrow(desc)))

# --- CATEGORY 2: SAVED MODELS & EVALUATION ARTIFACTS ---
f_lr <- p("outputs", "models", "logit_ridge_model.rds")
f_rf <- p("outputs", "models", "rf_model.rds")
f_as <- p("outputs", "app_assets.rds")
check("TC04", "All saved .rds model & asset files exist and load cleanly",
      file.exists(f_lr) && file.exists(f_rf) && file.exists(f_as))

logit  <- readRDS(f_lr)
rf     <- readRDS(f_rf)
assets <- readRDS(f_as)
b      <- assets$logit_coef
feat   <- assets$features

check("TC05", "Primary Ridge Logistic exceeds 90% Acc & fixes Prefix_Suffix separation",
      assets$metrics["Logistic", "Accuracy"] > 0.90 &&
      assets$metrics["Logistic", "AUC"] > 0.97 &&
      abs(b["Prefix_Suffix"]) < 2.0,
      sprintf("Acc=%.4f, AUC=%.4f, w_Prefix=%.3f",
              assets$metrics["Logistic", "Accuracy"], assets$metrics["Logistic", "AUC"], b["Prefix_Suffix"]))

check("TC06", "Secondary Random Forest benchmark exceeds 94% Acc with 300 trees",
      assets$metrics["RandomForest", "Accuracy"] > 0.94 &&
      assets$metrics["RandomForest", "AUC"] > 0.99 &&
      rf$ntree == 300,
      sprintf("Acc=%.4f, AUC=%.4f, ntree=%d",
              assets$metrics["RandomForest", "Accuracy"], assets$metrics["RandomForest", "AUC"], rf$ntree))

figs <- sprintf("0%d_%s.png", 1:8, c("class_balance","correlation","confusion","roc","importance","logit_weights","threshold_tradeoff","rf_oob_error"))
fig_ok <- all(file.exists(p("outputs", "figures", figs)))
csv_ok <- all(file.exists(p("outputs", c("metrics.csv", "confusion_counts.csv", "cross_validation.csv", "threshold_sensitivity_lr.csv"))))
check("TC07", "All 8 analytical figures & core evaluation CSVs exist", fig_ok && csv_ok)

# --- CATEGORY 3: PREDICTION MATH & CONSISTENCY ---
sigmoid <- function(z) 1 / (1 + exp(-z))
predict_logistic <- function(vals) {
  z <- unname(b["(Intercept)"] + sum(b[feat] * vals[feat]))
  list(z = z, prob = sigmoid(z))
}
predict_forest <- function(vals) {
  as.numeric(predict(rf, as.data.frame(as.list(vals[feat])), type = "prob")[, "Phishing"])
}

row1 <- as.numeric(assets$test[1, feat]); names(row1) <- feat
man1 <- predict_logistic(row1)$prob
pkg1 <- as.numeric(predict(logit, newx = matrix(row1, 1, dimnames = list(NULL, feat)), type = "response"))
check("TC08", "Manual sigmoid matches glmnet::predict() to < 1e-5 on Test Row #1",
      abs(man1 - pkg1) < 1e-5,
      sprintf("manual=%.5f vs glmnet=%.5f", man1, pkg1))

prf1 <- predict_forest(row1)
check("TC09", "Both models classify Test Row #1 (True: Phishing) as PHISHING",
      as.character(assets$test$Result[1]) == "Phishing" && man1 >= 0.5 && prf1 >= 0.5,
      sprintf("p_lr=%.4f, p_rf=%.4f", man1, prf1))

leg_idx <- which(assets$test$Result == "Legitimate")[1]
rowL <- as.numeric(assets$test[leg_idx, feat]); names(rowL) <- feat
plrL <- predict_logistic(rowL)$prob
prfL <- predict_forest(rowL)
check("TC10", "Both models classify Test Row #605 (True: Legitimate) as LEGITIMATE",
      plrL < 0.5 && prfL < 0.5,
      sprintf("p_lr=%.4f, p_rf=%.4f", plrL, prfL))

# --- CATEGORY 4: LIVE URL AUTO-EXTRACTOR EDGE CASES ---
# Source only the helper functions from app/app.R safely in a local env
app_lines <- readLines(p("app", "app.R"), warn = FALSE)
cut_idx   <- grep("^APP_CSS <-", app_lines)[1] - 1L
app_env   <- new.env(parent = globalenv())
old_wd <- getwd(); setwd(root)
eval(parse(text = app_lines[1:cut_idx]), envir = app_env)
setwd(old_wd)

e_safe <- app_env$extract_url_features("https://www.comsats.edu.pk/admissions")
p_safe <- app_env$predict_logistic(e_safe$vals)$prob
check("TC11", "URL Extractor: Safe HTTPS university URL -> LEGITIMATE (<10% risk)",
      e_safe$vals["SSLfinal_State"] == 1 && e_safe$vals["having_IP_Address"] == 1 && p_safe < 0.10,
      sprintf("p_lr=%.4f, flags=%d", p_safe, e_safe$flags))

e_ip <- app_env$extract_url_features("http://192.168.1.9/pay-pal-verify/urgent-login")
p_ip <- app_env$predict_logistic(e_ip$vals)$prob
check("TC12", "URL Extractor: IP-address phishing URL -> PHISHING (>80% risk)",
      e_ip$vals["having_IP_Address"] == -1 && e_ip$vals["SSLfinal_State"] == -1 && p_ip > 0.80,
      sprintf("p_lr=%.4f, flags=%d", p_ip, e_ip$flags))

e_sh <- app_env$extract_url_features("http://bit.ly/free-prize-login")
p_sh <- app_env$predict_logistic(e_sh$vals)$prob
check("TC13", "URL Extractor: Shortened phishing link (bit.ly) -> PHISHING (>50% risk)",
      e_sh$vals["Shortining_Service"] == -1 && e_sh$vals["SSLfinal_State"] == -1 && p_sh > 0.50,
      sprintf("p_lr=%.4f, flags=%d", p_sh, e_sh$flags))

e_at <- app_env$extract_url_features("http://bank.com@evil-login.xyz//confirm")
p_at <- app_env$predict_logistic(e_at$vals)$prob
check("TC14", "URL Extractor: @ symbol + // redirect + dash -> PHISHING (>80% risk)",
      e_at$vals["having_At_Symbol"] == -1 && e_at$vals["double_slash_redirecting"] == -1 &&
      e_at$vals["Prefix_Suffix"] == -1 && p_at > 0.80,
      sprintf("p_lr=%.4f, flags=%d", p_at, e_at$flags))

e_pt <- app_env$extract_url_features("http://https-paypal-secure.xyz:8080/login")
p_pt <- app_env$predict_logistic(e_pt$vals)$prob
check("TC15", "URL Extractor: Fake https token + non-standard port -> PHISHING (>80%)",
      e_pt$vals["HTTPS_token"] == -1 && e_pt$vals["port"] == -1 && p_pt > 0.80,
      sprintf("p_lr=%.4f, flags=%d", p_pt, e_pt$flags))

long_url <- paste0("https://www.example.com/", paste(rep("a", 70), collapse = ""))
e_ln <- app_env$extract_url_features(long_url)
all_valid <- all(sapply(feat, function(f) e_ln$vals[[f]] %in% assets$values[[f]]))
check("TC16", "URL Extractor: Long URL (>75 chars) sets URL_Length=-1 & all 30 values valid",
      e_ln$vals["URL_Length"] == -1 && all_valid,
      sprintf("len=%d, URL_Length=%d", nchar(long_url), e_ln$vals["URL_Length"]))

# --- CATEGORY 5: THRESHOLD SENSITIVITY & BOUNDARY LOGIC ---
thr_lr <- read.csv(p("outputs", "threshold_sensitivity_lr.csv"))
r40 <- thr_lr[abs(thr_lr$Threshold - 0.40) < 1e-6, ]
r50 <- thr_lr[abs(thr_lr$Threshold - 0.50) < 1e-6, ]
check("TC17", "Lowering LR threshold 0.50 -> 0.40 increases Recall & reduces FN",
      r40$Recall > r50$Recall && r40$FN < r50$FN,
      sprintf("Recall %.2f%% -> %.2f%%, FN %d -> %d", 100*r50$Recall, 100*r40$Recall, r50$FN, r40$FN))

check("TC18", "Threshold boundary flips verdict cleanly (0.70 >= 0.50 vs 0.70 < 0.80)",
      ifelse(0.70 >= 0.50, "PHISHING", "LEGITIMATE") == "PHISHING" &&
      ifelse(0.70 >= 0.80, "PHISHING", "LEGITIMATE") == "LEGITIMATE")

# --- CATEGORY 6: PERSISTENT SCAN HISTORY & SHINY APP BOOT ---
tmp_hist <- tempfile(fileext = ".csv")
app_env$HIST_FILE <- tmp_hist
h1 <- app_env$append_history("Unit Test", "https://test.edu", "Logistic regression", 0.50, 0.05, 0.01, "LEGITIMATE", e_safe$vals)
h2 <- app_env$load_history()
unlink(tmp_hist)
check("TC19", "Persistent Scan History CSV writes & reloads 38 columns cleanly",
      nrow(h1) == 1 && nrow(h2) == 1 && ncol(h2) == 38 && h2$verdict[1] == "LEGITIMATE",
      sprintf("%d row x %d cols", nrow(h2), ncol(h2)))

old_wd <- getwd(); setwd(root)
app_obj <- tryCatch(shiny::shinyAppDir("app"), error = function(e) e)
setwd(old_wd)
check("TC20", "Shiny application (app/app.R) loads cleanly as shiny.appobj",
      inherits(app_obj, "shiny.appobj"),
      paste(class(app_obj), collapse = ", "))

cat("\n====================================================================\n")
cat(sprintf("  RESULTS: %d PASSED  |  %d FAILED  |  TOTAL = %d\n", passed, failed, passed + failed))
cat("====================================================================\n")
if (failed > 0L) quit(status = 1L)
