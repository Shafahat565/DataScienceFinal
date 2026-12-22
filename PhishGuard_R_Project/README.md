# PhishGuard: Phishing Website Detector (R project)

A small data science project for cybersecurity: decide whether a website is **phishing** or **legitimate**
from 30 simple features, driven by **ridge-regularized logistic regression (primary explainable model)** with
**random forest (secondary non-linear benchmark)** alongside it, then demonstrate both in a **Shiny** web app.
Everything is written in R.

Results on the honest (de-duplicated) test set: primary ridge logistic regression **91.79% accuracy (0.9771 AUC)**
in ~1 second with full per-feature explainability; secondary random forest benchmark **95.21% accuracy (0.9906 AUC)**.

## Folder map

| Path | What it is |
|---|---|
| `data/phishing_raw.csv` | The dataset (UCI Phishing Websites, 11,055 rows) |
| `data/feature_descriptions.csv` | Plain-language meaning of each of the 30 features |
| `data/README_data.txt` | Source, citation and notes about the data |
| `notebook/PhishGuard_Notebook.Rmd` | The full R notebook: clean, split, train, evaluate, save |
| `notebook/PhishGuard_Notebook.html` | The same notebook already run (open in any browser) |
| `app/app.R` | Modern 6-tab Shiny web app: Live URL Auto-Extractor + Manual 30-Feature Mode + Persistent Scan History CSV |
| `outputs/scan_history.csv` | Persistent dataset log recording every URL & manual scan (timestamp, URL, model, probabilities, verdict, 30 features) |
| `outputs/` | Saved models, metrics, threshold analysis, charts, visual mindmaps & diagrams (already included) |
| `docs/PhishGuard_Project_Proposal.pdf` | Original approved project proposal |
| `docs/PhishGuard_Final_Report.pdf` | Concise 6-page Semester Project Final Report for submission (FA23-BCS-115 & FA23-BCS-154) |
| `docs/PhishGuard_Master_Study_Book.pdf` | All-in-One Master Study Book: Mindmaps, Formulas, Complete Visual Dry Run, Random Forest Primer, Code Walkthrough & 36 Viva Q&As |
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
