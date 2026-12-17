# PhishGuard - Shiny demo app
# Run from the project folder with:  shiny::runApp("app")
# (First run notebook/PhishGuard_Notebook.Rmd once, so the models exist in outputs/.)

library(shiny)
library(randomForest)

# ---------------------------------------------------------------- load models and helper data
find_out <- function() {
  for (d in c("../outputs", "outputs")) {
    if (file.exists(file.path(d, "app_assets.rds"))) return(d)
  }
  stop("outputs/app_assets.rds not found. Knit notebook/PhishGuard_Notebook.Rmd first.")
}
OUT    <- find_out()
assets <- readRDS(file.path(OUT, "app_assets.rds"))
rf     <- readRDS(file.path(OUT, "models", "rf_model.rds"))

feat   <- assets$features          # the 30 feature names
info   <- assets$info              # feature, group, description
b      <- assets$logit_coef        # intercept + 30 weights of the logistic regression
groups <- unique(info$group)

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

# ---------------------------------------------------------------- user interface
feature_input <- function(f) {
  d <- info$description[info$feature == f]
  selectInput(
    paste0("f_", f),
    label = tagList(strong(f), br(),
                    span(d, style = "font-size:11px;color:#666;font-weight:normal")),
    choices  = as.character(assets$values[[f]]),
    selected = as.character(assets$typical_legit[[f]]),
    width = "100%"
  )
}

group_block <- function(g) {
  fs <- info$feature[info$group == g]
  tagList(
    h4(g, style = "border-bottom:2px solid #1E5FA8;padding-bottom:3px;margin-top:18px;"),
    fluidRow(lapply(fs, function(f) column(4, feature_input(f))))
  )
}

ui <- fluidPage(
  titlePanel("PhishGuard: Phishing Website Detector"),
  sidebarLayout(
    sidebarPanel(
      width = 3,
      h4("1. Quick fill"),
      actionButton("btn_legit", "Typical legitimate site", width = "100%"),
      br(), br(),
      actionButton("btn_phish", "Typical phishing site", width = "100%"),
      br(), br(),
      actionButton("btn_random", "Random site from test set", width = "100%"),
      br(), br(),
      h4("2. Settings"),
      selectInput("model", "Model that decides",
                  c("Random forest", "Logistic regression")),
      sliderInput("thr", "Phishing threshold", min = 0.1, max = 0.9, value = 0.5, step = 0.05),
      h4("3. Verdict"),
      uiOutput("verdict"),
      uiOutput("truth"),
      hr(),
      helpText("Each feature is coded -1, 0 or 1 in the dataset. ",
               "Change any value and the verdict updates at once.")
    ),
    mainPanel(
      width = 9,
      tabsetPanel(
        tabPanel("Detector",
                 p("Describe the website with the 30 features below (or use Quick fill)."),
                 lapply(groups, group_block)),
        tabPanel("Why this verdict?",
                 br(),
                 fluidRow(
                   column(5, h4("Both models side by side"), plotOutput("probplot", height = 260)),
                   column(7, h4("What pushed the logistic regression?"),
                          plotOutput("contribplot", height = 330))
                 ),
                 verbatimTextOutput("working")),
        tabPanel("Model performance",
                 br(),
                 p("Results on the held-out test set (duplicates removed before splitting)."),
                 tableOutput("metrics"),
                 fluidRow(
                   column(6, plotOutput("rocplot", height = 320)),
                   column(6, plotOutput("impplot", height = 320))
                 )),
        tabPanel("Feature guide", br(), tableOutput("featuretable")),
        tabPanel("About",
                 br(),
                 p("PhishGuard classifies a website as phishing or legitimate from 30 pre-computed features."),
                 p("Data: Phishing Websites dataset, UCI Machine Learning Repository (Mohammad and McCluskey, 2012),",
                   "https://doi.org/10.24432/C51W2X."),
                 p("Models: random forest and ridge-regularized logistic regression, trained in R."),
                 p(strong("Limits:"), "the app takes features that are already extracted, it cannot read a raw URL;",
                   "the data is from about 2012 to 2015; this is a learning demo, not a security product.")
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

  example <- reactiveVal(NULL)   # remembers the random test example (to show its true label)

  observeEvent(input$btn_legit, { example(NULL); set_inputs(assets$typical_legit) })
  observeEvent(input$btn_phish, { example(NULL); set_inputs(assets$typical_phish) })
  observeEvent(input$btn_random, {
    i <- sample(nrow(assets$test), 1)
    row <- assets$test[i, ]
    example(list(vals = as.numeric(row[feat]), label = as.character(row$Result)))
    set_inputs(as.list(row[feat]))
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
    col <- if (r$label == "PHISHING") "#C62828" else "#2E7D32"
    div(style = paste0("padding:12px;border-radius:8px;color:white;background:", col, ";"),
        h3(r$label, style = "margin:0 0 4px 0;"),
        sprintf("Phishing probability: %.1f%%", 100 * r$prob))
  })

  output$truth <- renderUI({
    ex <- example()
    if (is.null(ex)) return(NULL)
    if (!isTRUE(all.equal(unname(current()), ex$vals))) return(NULL)   # user changed something
    div(style = "margin-top:8px;font-size:13px;",
        "True label of this test example: ", strong(toupper(ex$label)))
  })

  output$probplot <- renderPlot({
    r <- result()
    par(mar = c(4, 7, 2, 1))
    bp <- barplot(c(`Logistic` = r$p_lr, `Random forest` = r$p_rf), horiz = TRUE, xlim = c(0, 1),
                  col = c("#E65100", "#1E5FA8"), las = 1, xlab = "Probability of phishing")
    abline(v = input$thr, lty = 2, lwd = 2)
    text(input$thr, max(bp) + 0.75, "threshold", cex = 0.8, xpd = NA)
  })

  output$contribplot <- renderPlot({
    r <- result()
    ct <- b[feat] * r$vals
    top <- head(ct[order(-abs(ct))], 10)
    top <- rev(top)
    par(mar = c(4, 12, 2, 1))
    barplot(top, horiz = TRUE, las = 1, col = ifelse(top > 0, "#C62828", "#2E7D32"),
            xlab = "weight x value   (red = towards phishing, green = towards legitimate)")
    abline(v = 0)
  })

  output$working <- renderText({
    r <- result()
    paste0("Logistic regression working:\n",
           "  z = intercept + sum(weight x value) = ", round(b["(Intercept)"], 3), " + ",
           round(r$z - b["(Intercept)"], 3), " = ", round(r$z, 3), "\n",
           "  probability = 1 / (1 + e^(-z)) = ", round(r$p_lr, 4), "\n",
           "Random forest working:\n",
           "  300 trees vote; share of trees voting phishing = ", round(r$p_rf, 4), "\n")
  })

  output$metrics <- renderTable(round(assets$metrics, 4), rownames = TRUE)

  output$rocplot <- renderPlot({
    roc <- assets$roc
    cols <- c("Logistic regression" = "#E65100", "Random forest" = "#1E5FA8")
    plot(NULL, xlim = c(0, 1), ylim = c(0, 1), xlab = "False positive rate",
         ylab = "True positive rate", main = "ROC curves")
    abline(0, 1, lty = 2, col = "grey50")
    for (m in names(cols)) {
      d <- roc[roc$Model == m, ]
      lines(d$FPR, d$TPR, col = cols[m], lwd = 2)
    }
    legend("bottomright", legend = names(cols), col = cols, lwd = 2, bty = "n")
  })

  output$impplot <- renderPlot({
    imp <- head(assets$importance, 12)
    par(mar = c(4, 11, 3, 1))
    barplot(rev(imp$MeanDecreaseGini), names.arg = rev(imp$feature), horiz = TRUE, las = 1,
            col = "#1E5FA8", main = "Random forest: top 12 features", xlab = "Importance (Gini)")
  })

  output$featuretable <- renderTable(info, rownames = FALSE)
}

shinyApp(ui, server)
