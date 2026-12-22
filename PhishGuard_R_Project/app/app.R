# PhishGuard - Modern Interactive Shiny Web Application
# Run from the project folder with:  shiny::runApp("app")  or  source("run_app.R")
# Features:
#   1. Live URL Auto-Extractor (parses raw URL -> auto-updates 30 feature dropdowns on screen)
#   2. Full Manual / Preset Mode (all 30 features remain dynamically editable)
#   3. Persistent Scan History & Dataset Builder (saves every scan to outputs/scan_history.csv)
#   4. Modern dark-sidebar + crisp-card UI inspired by ChainVault FinOps

library(shiny)
library(randomForest)

# ---------------------------------------------------------------- load models and helper data
find_out <- function() {
  for (d in c("../outputs", "outputs")) {
    if (file.exists(file.path(d, "app_assets.rds"))) return(d)
  }
  stop("outputs/app_assets.rds not found. Knit notebook/PhishGuard_Notebook.Rmd first.")
}
OUT        <- find_out()
HIST_FILE  <- file.path(OUT, "scan_history.csv")
assets     <- readRDS(file.path(OUT, "app_assets.rds"))
rf         <- readRDS(file.path(OUT, "models", "rf_model.rds"))

feat       <- assets$features          # the 30 feature names
info       <- assets$info              # feature, group, description
b          <- assets$logit_coef        # intercept + 30 weights of Ridge logistic regression
groups     <- unique(info$group)

# ---------------------------------------------------------------- prediction functions
sigmoid <- function(z) 1 / (1 + exp(-z))

predict_logistic <- function(vals) {
  z <- unname(b["(Intercept)"] + sum(b[feat] * vals[feat]))
  list(z = z, prob = sigmoid(z))
}
predict_forest <- function(vals) {
  newdata <- as.data.frame(as.list(vals[feat]))
  as.numeric(predict(rf, newdata, type = "prob")[, "Phishing"])
}

# ---------------------------------------------------------------- URL Auto Feature Extractor (pure R, offline-safe)
extract_url_features <- function(raw_url) {
  u <- trimws(raw_url)
  if (!nzchar(u)) return(NULL)
  if (!grepl("^https?://", u, ignore.case = TRUE)) u <- paste0("http://", u)

  has_https <- grepl("^https://", u, ignore.case = TRUE)
  no_proto  <- sub("^https?://", "", u, ignore.case = TRUE)
  host_port <- sub("/.*$", "", no_proto)
  host_port <- sub("\\?.*$", "", host_port)
  host_port <- sub("^.*@", "", host_port)
  host      <- tolower(sub(":[0-9]+$", "", host_port))
  has_port  <- grepl(":[0-9]+$", host_port) && !grepl(":(80|443)$", host_port)

  # 10 direct lexical / address-bar features parsed from the URL string
  is_ip      <- grepl("^([0-9]{1,3}\\.){3}[0-9]{1,3}$", host) || grepl("^0x[0-9a-f]+", host)
  u_len      <- nchar(u)
  f_len      <- if (u_len < 54) 1 else if (u_len <= 75) 0 else -1
  is_short   <- grepl("(^|\\.)(bit\\.ly|tinyurl\\.com|goo\\.gl|t\\.co|ow\\.ly|is\\.gd|cutt\\.ly|rb\\.gy|tiny\\.cc)$", host)
  has_at     <- grepl("@", u, fixed = TRUE)
  # Check for // after protocol
  dbl_slash  <- grepl("//", no_proto, fixed = TRUE)
  has_dash   <- grepl("-", host, fixed = TRUE)
  host_clean <- sub("^www\\.", "", host)
  dots       <- length(gregexpr("\\.", host_clean)[[1]])
  if (gregexpr("\\.", host_clean)[[1]][1] == -1) dots <- 0
  f_subdom   <- if (dots <= 1) 1 else if (dots == 2) 0 else -1
  https_tok  <- grepl("https", host, fixed = TRUE)

  # Suspicious lexical keywords / risky TLDs for heuristic SSL & DOM baseline
  sus_kw  <- grepl("(login|verify|secure|account|update|bank|paypal|confirm|signin|free|prize|wallet|urgent)", u, ignore.case = TRUE)
  bad_tld <- grepl("\\.(xyz|tk|ml|ga|cf|gq|top|club|ru|buzz)$", host)
  good_tld <- grepl("\\.(edu|gov|org|edu\\.pk|gov\\.pk|ac\\.uk)$", host)

  f_ssl <- if (!has_https) -1 else if (is_ip || is_short || (has_dash && sus_kw) || bad_tld) 0 else 1

  # Start from typical legitimate or typical phishing baseline depending on strong lexical risk
  risk_flags <- sum(c(is_ip, is_short, has_at, dbl_slash, has_dash, https_tok, !has_https, sus_kw, bad_tld, f_subdom == -1))
  vals <- if (risk_flags >= 3) as.numeric(assets$typical_phish) else as.numeric(assets$typical_legit)
  names(vals) <- feat

  # Apply all 10 directly extracted URL features
  vals["having_IP_Address"]        <- if (is_ip) -1 else 1
  vals["URL_Length"]               <- f_len
  vals["Shortining_Service"]       <- if (is_short) -1 else 1
  vals["having_At_Symbol"]         <- if (has_at) -1 else 1
  vals["double_slash_redirecting"] <- if (dbl_slash) -1 else 1
  vals["Prefix_Suffix"]            <- if (has_dash) -1 else 1
  vals["having_Sub_Domain"]        <- f_subdom
  vals["SSLfinal_State"]           <- f_ssl
  vals["port"]                     <- if (has_port) -1 else 1
  vals["HTTPS_token"]              <- if (https_tok) -1 else 1

  # Refine a few correlated signals when URL is clearly safe (.edu/.gov + https + clean) or clearly risky
  if (has_https && !is_ip && !has_dash && !is_short && !sus_kw && (good_tld || f_subdom == 1)) {
    vals["URL_of_Anchor"] <- 1
    vals["SFH"]           <- 1
    vals["Prefix_Suffix"] <- 1
  } else if (risk_flags >= 3) {
    vals["URL_of_Anchor"] <- -1
    vals["SFH"]           <- -1
  }

  # Snap every value to valid choices in dataset
  for (f in feat) {
    valid <- assets$values[[f]]
    if (!(vals[[f]] %in% valid)) vals[[f]] <- valid[which.min(abs(valid - vals[[f]]))]
  }

  list(
    url = u,
    host = host,
    vals = vals,
    flags = risk_flags,
    extracted_summary = sprintf(
      "Host: %s | HTTPS: %s | Length: %d chars (%d) | IP: %s | Dash: %s | Shortener: %s | Subdomains: %d dots (%d)",
      host, ifelse(has_https, "Yes", "No"), u_len, f_len,
      ifelse(is_ip, "Yes (-1)", "No (1)"),
      ifelse(has_dash, "Yes (-1)", "No (1)"),
      ifelse(is_short, "Yes (-1)", "No (1)"),
      dots, f_subdom
    )
  )
}

# ---------------------------------------------------------------- Persistent Scan History helpers
empty_history <- function() {
  base <- data.frame(
    timestamp     = character(),
    mode          = character(),
    url_input     = character(),
    model         = character(),
    threshold     = numeric(),
    prob_logistic = numeric(),
    prob_rf       = numeric(),
    verdict       = character(),
    stringsAsFactors = FALSE
  )
  for (f in feat) base[[f]] <- numeric()
  base
}

load_history <- function() {
  if (file.exists(HIST_FILE)) {
    tryCatch(read.csv(HIST_FILE, stringsAsFactors = FALSE), error = function(e) empty_history())
  } else {
    empty_history()
  }
}

append_history <- function(mode_lbl, url_txt, model_lbl, thr_val, p_lr, p_rf, verdict_lbl, vals_vec) {
  h <- load_history()
  row_df <- data.frame(
    timestamp     = format(Sys.time(), "%Y-%m-%d %H:%M:%S"),
    mode          = mode_lbl,
    url_input     = if (nzchar(url_txt)) url_txt else "(Manual / Preset Features)",
    model         = model_lbl,
    threshold     = thr_val,
    prob_logistic = round(p_lr, 4),
    prob_rf       = round(p_rf, 4),
    verdict       = verdict_lbl,
    stringsAsFactors = FALSE
  )
  for (f in feat) row_df[[f]] <- as.numeric(vals_vec[[f]])
  h_new <- rbind(row_df, h)
  write.csv(h_new, HIST_FILE, row.names = FALSE)
  h_new
}

# ---------------------------------------------------------------- UI helpers & ChainVault-inspired CSS
APP_CSS <- "
  :root {
    --sidebar: #0D1117; --sidebar-card: #161B22; --primary: #1D63ED;
    --red: #CF222E; --green: #1A7F37; --amber: #D97706;
    --bg: #F6F8FA; --card: #FFFFFF; --line: #D0D7DE; --ink: #1F2328; --mute: #656D76;
  }
  body { background: var(--bg); color: var(--ink); font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; }
  .container-fluid { padding: 0; }
  .pg-topbar {
    background: #0D1117; color: #FFFFFF; padding: 12px 22px;
    border-bottom: 3px solid #1D63ED; display: flex; align-items: center; justify-content: space-between;
  }
  .pg-brand { font-size: 20px; font-weight: 800; letter-spacing: -0.3px; }
  .pg-brand span { color: #7DD3FC; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 1px; margin-left: 10px; }
  .pg-pill { background: #1C2636; border: 1px solid #388BFD; color: #93C5FD; padding: 3px 10px; border-radius: 999px; font-size: 11.5px; font-weight: 600; }
  .pg-wrap { padding: 16px 20px; }
  .well {
    background: var(--sidebar) !important; color: #E2E8F0 !important;
    border: 1px solid #30363D !important; border-radius: 12px !important; padding: 16px !important;
    box-shadow: 0 4px 12px rgba(0,0,0,0.12);
  }
  .well h4 { color: #7DD3FC; font-size: 12.5px; text-transform: uppercase; letter-spacing: 0.7px; font-weight: 700; margin-top: 14px; margin-bottom: 8px; }
  .well .control-label { color: #CBD5E1 !important; font-size: 12.5px; }
  .well .help-block { color: #94A3B8 !important; font-size: 11.5px; }
  .well .btn { border-radius: 8px; font-weight: 600; font-size: 12.5px; border: 1px solid #30363D; background: #161B22; color: #F8FAFC; }
  .well .btn:hover { background: #1C2636; border-color: #388BFD; color: #FFFFFF; }
  .btn-pg-primary { background: #1D63ED !important; border-color: #1D63ED !important; color: #FFFFFF !important; font-weight: 700 !important; border-radius: 8px !important; }
  .btn-pg-primary:hover { background: #1552C7 !important; }
  .btn-pg-save { background: #1A7F37 !important; border-color: #1A7F37 !important; color: #FFFFFF !important; margin-top: 8px; }
  .pg-card {
    background: var(--card); border: 1px solid var(--line); border-radius: 10px;
    padding: 15px 18px; margin-bottom: 14px; box-shadow: 0 1px 3px rgba(31,35,40,0.06);
  }
  .pg-url-card { border-left: 5px solid #1D63ED; background: linear-gradient(180deg, #FFFFFF 0%, #F8FAFC 100%); }
  .pg-kpi-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 14px; }
  .pg-kpi { background: #FFFFFF; border: 1px solid #D0D7DE; border-top: 3px solid #1D63ED; border-radius: 9px; padding: 11px 14px; }
  .pg-kpi.red { border-top-color: #CF222E; } .pg-kpi.green { border-top-color: #1A7F37; } .pg-kpi.amber { border-top-color: #D97706; }
  .pg-kpi-lbl { font-size: 11px; text-transform: uppercase; font-weight: 700; color: #656D76; }
  .pg-kpi-val { font-size: 22px; font-weight: 800; color: #0D1117; margin-top: 2px; }
  .nav-tabs { border-bottom: 2px solid #D0D7DE; margin-bottom: 12px; }
  .nav-tabs > li > a { font-weight: 600; color: #475569; border-radius: 8px 8px 0 0; }
  .nav-tabs > li.active > a, .nav-tabs > li.active > a:focus { color: #1D63ED !important; border-bottom-color: transparent; background: #FFFFFF; }
  .pg-extract-badge { background: #EFF6FF; border: 1px solid #BFDBFE; color: #1E3A8A; padding: 8px 12px; border-radius: 7px; font-size: 12px; margin-top: 8px; }
"

feature_input <- function(f) {
  d <- info$description[info$feature == f]
  selectInput(
    paste0("f_", f),
    label = tagList(strong(f), br(),
                    span(d, style = "font-size:11px;color:#656D76;font-weight:normal")),
    choices  = as.character(assets$values[[f]]),
    selected = as.character(assets$typical_legit[[f]]),
    width = "100%"
  )
}

group_block <- function(g) {
  fs <- info$feature[info$group == g]
  div(class = "pg-card",
      h4(g, style = "margin-top:0;color:#0D1117;font-weight:700;border-bottom:2px solid #1D63ED;padding-bottom:4px;margin-bottom:12px;"),
      fluidRow(lapply(fs, function(f) column(4, feature_input(f)))))
}

# ---------------------------------------------------------------- user interface
ui <- fluidPage(
  tags$head(tags$style(HTML(APP_CSS))),
  div(class = "pg-topbar",
      div(class = "pg-brand", "PhishGuard", tags$span("Cybersecurity ML Detector")),
      div(class = "pg-pill", "Primary: Ridge Logistic (91.8%)  |  Benchmark: Random Forest (95.2%)")
  ),
  div(class = "pg-wrap",
    sidebarLayout(
      sidebarPanel(
        width = 3,
        h4("1. Quick Fill Presets", style = "margin-top:0;"),
        actionButton("btn_legit",  "Typical legitimate site",   width = "100%"),
        div(style = "height:6px;"),
        actionButton("btn_phish",  "Typical phishing site",     width = "100%"),
        div(style = "height:6px;"),
        actionButton("btn_random", "Random site from test set", width = "100%"),
        h4("2. Model Settings"),
        selectInput("model", "Model that decides",
                    c("Logistic regression", "Random forest"),
                    selected = "Logistic regression"),
        sliderInput("thr", "Phishing threshold", min = 0.1, max = 0.9, value = 0.5, step = 0.05),
        h4("3. Live Verdict"),
        uiOutput("verdict"),
        uiOutput("truth"),
        actionButton("btn_save_hist", "Save Current Scan to History", width = "100%", class = "btn-pg-save"),
        hr(style = "border-color:#30363D;"),
        helpText("Use the Live URL Auto-Extractor OR adjust any of the 30 feature dropdowns manually — verdict & charts update immediately.")
      ),
      mainPanel(
        width = 9,
        tabsetPanel(
          id = "main_tabs",
          tabPanel("Detector",
                   div(class = "pg-card pg-url-card",
                       h4("Live URL Auto-Extractor (Dynamic Feature Mode)", style = "margin-top:0;color:#1D63ED;font-weight:800;"),
                       p("Enter any URL below to automatically extract URL/address-bar features, adjust the 30 dropdowns on screen, run both models, and log the scan to History. You can still tweak any dropdown manually afterward!",
                         style = "font-size:12.5px;color:#475569;margin-bottom:10px;"),
                       fluidRow(
                         column(8, textInput("url_input", NULL, placeholder = "e.g. http://192.168.1.9/pay-pal-verify/login  or  https://www.comsats.edu.pk", width = "100%")),
                         column(4, actionButton("btn_extract_url", "Extract Features & Scan URL", width = "100%", class = "btn-pg-primary"))
                       ),
                       div(style = "margin-top:4px;display:flex;gap:8px;flex-wrap:wrap;",
                           actionButton("btn_sample_phish_url", "Try Phishing URL Example", style = "font-size:11.5px;padding:4px 10px;"),
                           actionButton("btn_sample_safe_url",  "Try Safe URL Example",     style = "font-size:11.5px;padding:4px 10px;")
                       ),
                       uiOutput("extract_status")
                   ),
                   lapply(groups, group_block)),
          tabPanel("Why this verdict?",
                   div(class = "pg-card",
                     fluidRow(
                       column(5, h4("Both models side by side", style="font-weight:700;"), plotOutput("probplot", height = 260)),
                       column(7, h4("What pushed the logistic regression?", style="font-weight:700;"),
                              plotOutput("contribplot", height = 330))
                     ),
                     verbatimTextOutput("working")
                   )),
          tabPanel("Scan History",
                   uiOutput("hist_kpis"),
                   div(class = "pg-card",
                       div(style = "display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;",
                           h4("Persistent Scan Log & Newly Collected Dataset (outputs/scan_history.csv)", style = "margin:0;font-weight:700;"),
                           div(
                             downloadButton("dl_history", "Download CSV", class = "btn-pg-primary", style = "margin-right:6px;"),
                             actionButton("btn_clear_hist", "Clear History")
                           )
                       ),
                       tableOutput("history_table")
                   )),
          tabPanel("Model performance",
                   div(class = "pg-card",
                     p("Results on the held-out test set (5,206 duplicate rows removed before stratified 80/20 splitting)."),
                     tableOutput("metrics"),
                     fluidRow(
                       column(6, plotOutput("rocplot", height = 320)),
                       column(6, plotOutput("impplot", height = 320))
                     )
                   )),
          tabPanel("Feature guide", div(class = "pg-card", tableOutput("featuretable"))),
          tabPanel("About",
                   div(class = "pg-card",
                     h4("About PhishGuard", style = "font-weight:700;margin-top:0;"),
                     p("PhishGuard classifies websites as phishing or legitimate using 30 website features — supporting BOTH ",
                       strong("Live URL Auto-Extraction"), " and ", strong("Manual Feature Editing"), ", plus persistent ",
                       strong("Scan History CSV logging"), "."),
                     p("Data: Phishing Websites dataset, UCI Machine Learning Repository (Mohammad and McCluskey, 2012),",
                       "https://doi.org/10.24432/C51W2X."),
                     p("Models: ridge-regularized logistic regression (primary explainable model, 91.79% Acc / 0.9771 AUC) and random forest (secondary non-linear benchmark, 95.21% Acc / 0.9906 AUC), trained in R."),
                     p(strong("Note on URL Extractor:"), "10 lexical/address-bar features are parsed directly offline from the entered URL string without external APIs; DOM/WHOIS features are initialized from lexical risk cues and remain freely editable in the dropdowns.")
                   ))
        )
      )
    )
  )
)

# ---------------------------------------------------------------- server
server <- function(input, output, session) {

  set_inputs <- function(vals) {
    for (f in feat) updateSelectInput(session, paste0("f_", f), selected = as.character(vals[[f]]))
  }

  example     <- reactiveVal(NULL)
  extract_msg <- reactiveVal(NULL)
  history_rv  <- reactiveVal(load_history())

  observeEvent(input$btn_legit, { example(NULL); extract_msg(NULL); set_inputs(assets$typical_legit) })
  observeEvent(input$btn_phish, { example(NULL); extract_msg(NULL); set_inputs(assets$typical_phish) })
  observeEvent(input$btn_random, {
    extract_msg(NULL)
    i <- sample(nrow(assets$test), 1)
    row <- assets$test[i, ]
    example(list(vals = as.numeric(row[feat]), label = as.character(row$Result)))
    set_inputs(as.list(row[feat]))
  })

  # Sample URL helper buttons
  observeEvent(input$btn_sample_phish_url, {
    updateTextInput(session, "url_input", value = "http://192.168.1.9/pay-pal-verify/urgent-login?confirm=1")
  })
  observeEvent(input$btn_sample_safe_url, {
    updateTextInput(session, "url_input", value = "https://www.comsats.edu.pk/admissions")
  })

  # Live URL Auto-Extractor -> updates all 30 dropdowns + logs automatically to Scan History!
  observeEvent(input$btn_extract_url, {
    req(nzchar(trimws(input$url_input)))
    ext <- extract_url_features(input$url_input)
    if (is.null(ext)) return()
    example(NULL)
    set_inputs(as.list(ext$vals))
    lr  <- predict_logistic(ext$vals)
    prf <- predict_forest(ext$vals)
    chosen <- if (input$model == "Random forest") prf else lr$prob
    v_lbl  <- if (chosen >= input$thr) "PHISHING" else "LEGITIMATE"
    h_new  <- append_history("URL Auto-Extract", ext$url, input$model, input$thr, lr$prob, prf, v_lbl, ext$vals)
    history_rv(h_new)
    extract_msg(paste0(ext$extracted_summary, "  |  Logged to Scan History (#", nrow(h_new), ")"))
  })

  # Manual Save to History button
  observeEvent(input$btn_save_hist, {
    r <- result()
    h_new <- append_history("Manual / Preset", trimws(input$url_input), input$model, input$thr,
                            r$p_lr, r$p_rf, r$label, r$vals)
    history_rv(h_new)
    showNotification(paste0("Saved scan #", nrow(h_new), " to outputs/scan_history.csv"), type = "message", duration = 3)
  })

  observeEvent(input$btn_clear_hist, {
    h_empty <- empty_history()
    write.csv(h_empty, HIST_FILE, row.names = FALSE)
    history_rv(h_empty)
  })

  output$extract_status <- renderUI({
    msg <- extract_msg()
    if (is.null(msg)) return(NULL)
    div(class = "pg-extract-badge", strong("Auto-Extracted from URL: "), msg)
  })

  current <- reactive({
    v <- sapply(feat, function(f) {
      x <- input[[paste0("f_", f)]]
      req(x)
      as.numeric(x)
    })
    names(v) <- feat
    v
  })

  result <- reactive({
    v   <- current()
    lr  <- predict_logistic(v)
    prf <- predict_forest(v)
    chosen <- if (input$model == "Random forest") prf else lr$prob
    list(vals = v, z = lr$z, p_lr = lr$prob, p_rf = prf, prob = chosen,
         label = if (chosen >= input$thr) "PHISHING" else "LEGITIMATE")
  })

  output$verdict <- renderUI({
    r <- result()
    col <- if (r$label == "PHISHING") "#CF222E" else "#1A7F37"
    pct <- round(100 * r$prob, 1)
    div(style = paste0("padding:13px;border-radius:10px;color:white;background:", col, ";box-shadow:0 2px 8px rgba(0,0,0,0.25);"),
        h3(r$label, style = "margin:0 0 4px 0;font-weight:800;letter-spacing:0.5px;"),
        div(sprintf("Phishing risk: %.1f%%", pct), style = "font-size:13px;font-weight:600;"),
        div(style = "background:rgba(255,255,255,0.25);height:7px;border-radius:4px;margin-top:7px;overflow:hidden;",
            div(style = paste0("background:#FFFFFF;height:100%;width:", min(100, max(2, pct)), "%;"))))
  })

  output$truth <- renderUI({
    ex <- example()
    if (is.null(ex)) return(NULL)
    if (!isTRUE(all.equal(unname(current()), ex$vals))) return(NULL)
    div(style = "margin-top:8px;padding:6px 10px;border-radius:6px;background:#1C2636;border:1px solid #388BFD;font-size:12.5px;color:#E2E8F0;",
        "True label: ", strong(toupper(ex$label), style = "color:#FDE68A;"))
  })

  output$probplot <- renderPlot({
    r <- result()
    par(mar = c(4, 7.5, 2, 1))
    bp <- barplot(c(`Logistic` = r$p_lr, `Random forest` = r$p_rf), horiz = TRUE, xlim = c(0, 1),
                  col = c("#D97706", "#1D63ED"), las = 1, xlab = "Probability of phishing", border = NA)
    abline(v = input$thr, lty = 2, lwd = 2, col = "#0D1117")
    text(input$thr, max(bp) + 0.75, sprintf("thr = %.2f", input$thr), cex = 0.85, xpd = NA, font = 2)
  })

  output$contribplot <- renderPlot({
    r <- result()
    ct <- b[feat] * r$vals
    top <- rev(head(ct[order(-abs(ct))], 10))
    par(mar = c(4, 12, 2, 1))
    barplot(top, horiz = TRUE, las = 1, col = ifelse(top > 0, "#CF222E", "#1A7F37"), border = NA,
            xlab = "weight x value   (red = towards phishing, green = towards legitimate)")
    abline(v = 0, col = "#334155")
  })

  output$working <- renderText({
    r <- result()
    paste0("Primary Model — Ridge Logistic Regression:\n",
           "  z = intercept + sum(weight x value) = ", round(b["(Intercept)"], 3), " + ",
           round(r$z - b["(Intercept)"], 3), " = ", round(r$z, 3), "\n",
           "  probability = 1 / (1 + e^(-z)) = ", round(r$p_lr, 4), "\n",
           "Secondary Benchmark — Random Forest (300 trees):\n",
           "  share of trees voting phishing = ", round(r$p_rf, 4), " (", round(r$p_rf * 300), " / 300 trees)\n")
  })

  output$hist_kpis <- renderUI({
    h <- history_rv()
    n_tot <- nrow(h)
    n_ph  <- if (n_tot > 0) sum(h$verdict == "PHISHING") else 0
    n_lg  <- if (n_tot > 0) sum(h$verdict == "LEGITIMATE") else 0
    avg_p <- if (n_tot > 0) sprintf("%.1f%%", 100 * mean(h$prob_logistic)) else "0.0%"
    div(class = "pg-kpi-row",
        div(class = "pg-kpi",       div(class = "pg-kpi-lbl", "Total Scans Logged"), div(class = "pg-kpi-val", n_tot)),
        div(class = "pg-kpi red",   div(class = "pg-kpi-lbl", "Phishing Flagged"),   div(class = "pg-kpi-val", n_ph)),
        div(class = "pg-kpi green", div(class = "pg-kpi-lbl", "Legitimate Allowed"), div(class = "pg-kpi-val", n_lg)),
        div(class = "pg-kpi amber", div(class = "pg-kpi-lbl", "Avg Logistic Risk"),  div(class = "pg-kpi-val", avg_p)))
  })

  output$history_table <- renderTable({
    h <- history_rv()
    if (nrow(h) == 0) return(data.frame(Message = "No scans logged yet. Enter a URL on the Detector tab or click 'Save Current Scan to History'."))
    h[, c("timestamp", "mode", "url_input", "model", "prob_logistic", "prob_rf", "verdict")]
  }, rownames = FALSE)

  output$dl_history <- downloadHandler(
    filename = function() paste0("phishguard_scan_history_", format(Sys.Date(), "%Y%m%d"), ".csv"),
    content  = function(file) write.csv(history_rv(), file, row.names = FALSE)
  )

  output$metrics <- renderTable(round(assets$metrics, 4), rownames = TRUE)

  output$rocplot <- renderPlot({
    roc <- assets$roc
    cols <- c("Logistic regression" = "#D97706", "Random forest" = "#1D63ED")
    plot(NULL, xlim = c(0, 1), ylim = c(0, 1), xlab = "False positive rate",
         ylab = "True positive rate", main = "ROC curves")
    abline(0, 1, lty = 2, col = "grey50")
    for (m in names(cols)) {
      d <- roc[roc$Model == m, ]
      lines(d$FPR, d$TPR, col = cols[m], lwd = 2.2)
    }
    legend("bottomright", legend = names(cols), col = cols, lwd = 2.2, bty = "n")
  })

  output$impplot <- renderPlot({
    imp <- head(assets$importance, 12)
    par(mar = c(4, 11, 3, 1))
    barplot(rev(imp$MeanDecreaseGini), names.arg = rev(imp$feature), horiz = TRUE, las = 1,
            col = "#1D63ED", border = NA, main = "Random forest: top 12 features", xlab = "Importance (Gini)")
  })

  output$featuretable <- renderTable(info, rownames = FALSE)
}

shinyApp(ui, server)
