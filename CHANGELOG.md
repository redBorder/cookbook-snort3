cookbook-snort3 CHANGELOG
===============

## 1.1.9

  - Miguel Negrón
    - [68d1990] Merge pull request #40 from redBorder/improvement/#28026_cookbook_sbom_deps
  - manegron
    - [e516e9b] Add the cookbook dependencies and the installed packages to the SBOM

## 1.1.8

  - Miguel Negrón
    - [ab8d051] Merge pull request #39 from redBorder/improvement/#28023_actions_node24
  - manegron
    - [e6c23e7] Update the pinned actions to their Node 24 versions

## 1.1.7

  - Miguel Negrón
    - [afca0c8] Merge pull request #34 from redBorder/improvement/#27985_pin_ci_tools
  - manegron
    - [a4305b4] Pin the CI tools and restrict the workflow token

## 1.1.6

  - Miguel Negrón
    - [399cf0f] Merge pull request #33 from redBorder/bugfix/rpm_release
  - manegron
    - [399cf0f] Use the same RPM release as the other cookbooks

## 1.1.5

  - Miguel Negrón
    - [135fe1b] Merge pull request #32 from redBorder/feature/sbom
  - manegron
    - [135fe1b] Generate the SBOM and the vulnerability report of each release

## 1.1.4

  - manegron
    - [7023e7c] Upload cookbook only if opscode-erchef is active

## 1.1.3

  - Miguel Álvarez
    - [f99f70b] Fix metadata and CHANGELOG
    - [44940d6] Fix merge

## 1.1.2

  - Rafael Gomez
    - [ba9439c] define instance_params

## 1.1.1

  - Miguel Alvarez
    - [7e3a3d3] Major refactor for snort3 cookbook (#24)

## 1.0.1

  - jnavarrorb
    - [ff66d9b] Remove executable permissions on non-executable files

## 1.0.0

  - Miguel Alvarez
    - [7cb1838] Intrusion Sensor Release
    - [26128cf] Config BODY model
    - [fadec4e] Use LibML
    - [a5fe057] Add http_param_thresholds
    - [139931f] Add LibML
    - [e52d35c] Add new params to configure fifo queue
    - [e8be981] Add ENV
    - [d170561] Add software bypass profiles
    - [6f279f7] Remove force-setenforce 0 (#12)
    - [280c06a] Add intrusion thresholds (#11)
    - [e89f4df] Add segment init

## 0.1.7

  - Miguel Alvarez
    - [6f279f7] Remove force-setenforce 0 (#12)
    - [280c06a] Add intrusion thresholds (#11)

## 0.1.6

  - Miguel Alvarez
    - [280c06a] Add intrusion thresholds (#11)

## 0.1.5

  - nilsver
    - [d3c7d69] remove flush cache

## 0.1.4

  - Miguel Alvarez
    - [a434c47] Intrusion snort3 reputation (#6)
    - [0b17e04] Create snort.rules file for intrusion (#3)

## 0.1.3

  - Miguel Alvarez
    - [5c0c817] Add raw view for intrusion sensor (#5)
    - [0b17e04] Create snort.rules file for intrusion (#3)

## 0.1.2

  - Miguel Alvarez
    - [0b17e04] Create snort.rules file for intrusion (#3)

## 0.1.1

  - Miguel Alvarez
    - [262b1b8] IPvars per group and not global in intrusion

## 0.1.0

  - Miguel Alvarez
    - [8db07b2] Delete pkgs & SOURCES
    - [ba4adfc] Add output plugin
    - [e6042b8] Fix new modes
    - [5280313] Fix alert_http
    - [52db33d] Add intrusion proxy mode sending

0.0.1
-----
- [Miguel Álvarez <malvarez@redborder.com>]
  - First version

- - -
Check the [Markdown Syntax Guide](http://daringfireball.net/projects/markdown/syntax) for help with Markdown.

The [Github Flavored Markdown page](http://github.github.com/github-flavored-markdown/) describes the differences between markdown on github and standard markdown.
