# Run once. Installs the R packages used by the notebook and the app.
pkgs <- c("randomForest", "glmnet", "pROC", "ggplot2", "shiny", "rmarkdown", "knitr")
need <- pkgs[!pkgs %in% rownames(installed.packages())]
if (length(need)) install.packages(need)
cat("All packages ready.\n")
