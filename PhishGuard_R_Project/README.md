# PhishGuard: Phishing Website Detector (R project)

A small data science project for cybersecurity: decide whether a website is **phishing** or **legitimate**
from 30 simple features, using **logistic regression (ridge regularized)** and **random forest**, then
demonstrate the model in a **Shiny** web app. Everything is written in R.

Results on the honest (de-duplicated) test set: random forest about 95% accuracy, regularized logistic
regression about 92% accuracy. Training takes only a few seconds.

## Folder map

| Path | What it is |
|---|---|
| `data/phishing_raw.csv` | The dataset (UCI Phishing Websites, 11,055 rows) |
| `data/feature_descriptions.csv` | Plain-language meaning of each of the 30 features |
| `data/README_data.txt` | Source, citation and notes about the data |
| `notebook/PhishGuard_Notebook.Rmd` | The full R notebook: clean, split, train, evaluate, save |
| `notebook/PhishGuard_Notebook.html` | The same notebook already run (open in any browser) |
| `app/app.R` | The Shiny demo app |
| `outputs/` | Saved models, metrics, threshold analysis, charts, visual mindmaps & diagrams (already included) |
| `docs/PhishGuard_Project_Proposal.pdf` | Project proposal (formal format) |
| `docs/PhishGuard_Working_Guide.pdf` | Complete Master Working Guide: mindmaps, diagrams, all formulas, 7 numerical dry runs, results, viva Q&A |
| `docs/PhishGuard_Final_Report.pdf` | Submission-ready Semester Project Final Report (FA23-BCS-115 & FA23-BCS-154) |
| `install_packages.R`, `run_app.R`, `PhishGuard.Rproj` | Helpers |

## Quick start

1. Install R (4.1 or newer) and, optionally, RStudio.
2. Unzip the project. In RStudio open `PhishGuard.Rproj` (or set the R working directory to the project folder).
3. Install packages once: `source("install_packages.R")`
4. (Optional) Re-run the whole analysis: open `notebook/PhishGuard_Notebook.Rmd` and click **Knit**
   (about 30 seconds). This rebuilds everything in `outputs/`.
5. Start the demo app: `source("run_app.R")`, or in the console `shiny::runApp("app")`.

The app works straight away because the trained models are already saved in `outputs/`.
If you ever see an error about a missing file in `outputs/`, knit the notebook once.

## Using the notebook in Colab or Jupyter

The code chunks in the `.Rmd` file are plain R. In Google Colab (R runtime) or Jupyter with an R kernel, copy the
chunks into cells and replace the `root`/`p()` helper at the top with your own file paths.

## Packages used

`randomForest`, `glmnet`, `pROC`, `ggplot2`, `shiny`, `rmarkdown`, `knitr`

## Data source and credit

Mohammad, R. and McCluskey, L. (2012). Phishing Websites [Dataset]. UCI Machine Learning Repository.
https://doi.org/10.24432/C51W2X. See `data/README_data.txt` for notes about this copy of the file and
check the UCI page for licence terms.

## Limits

The app takes features that are already extracted; it cannot read a raw URL. The data is from about 2012 to 2015.
This is a learning demo, not a security product.
