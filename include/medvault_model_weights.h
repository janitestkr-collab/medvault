/*
 * Fixed On-Device MLP Weights for MedVault med_advisor (UID 1001, Read-Only)
 *
 * Generated locally by ml/train_mlp.py from ml/synthetic_vitals_windows.csv.
 * Dataset SHA-256: 7caf5ace8d20247c61e5f5ca8084be61e9ccdff8d5c4676e86862d10f09c56d6
 * Architecture: 8 -> 8 (ReLU) -> 3 (Softmax), 99 parameters.
 * Provenance: 100% synthetic mathematical waveforms (zero real patient data).
 * Educational demonstration only; not a certified clinical model.
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef MEDVAULT_MODEL_WEIGHTS_H
#define MEDVAULT_MODEL_WEIGHTS_H

#define MED_MODEL_WINDOW   8
#define MED_MODEL_IN_DIM   8
#define MED_MODEL_HID_DIM  8
#define MED_MODEL_OUT_DIM  3

static const float MED_MODEL_FEAT_MEAN[8] = { 105.4182446f, 10.5534394f, 92.3067013f, 90.7646716f, -1.6483489f, 103.7602926f, 1.0563433f, 38.9368618f };
static const float MED_MODEL_FEAT_STD[8] = { 22.7712922f, 19.6528244f, 6.0789149f, 6.9972376f, 4.7298025f, 13.8580505f, 0.3308236f, 7.3237790f };

static const float MED_MODEL_W1[8][8] = {
    { -0.4710335f, 0.2597261f, -0.1410109f, -1.8287981f, -0.4010568f, -0.2589384f, 0.9936345f, -0.4570407f },
    { 0.8815481f, 0.7405363f, 1.0073549f, 0.7981071f, 0.3026363f, -0.1029440f, 0.0591826f, -0.5876756f },
    { 0.0119692f, 0.0404598f, -0.7562812f, -0.9000403f, -0.3267827f, -0.1048844f, 0.5324807f, 0.1314909f },
    { -0.1482282f, -0.3288807f, 0.2422117f, 0.0524298f, -0.5333322f, 0.6255148f, 0.4353941f, -0.1693733f },
    { 0.2660096f, 0.5253166f, 0.5472415f, 1.0547889f, 0.7837039f, -1.5362594f, 0.3689392f, 0.1241988f },
    { 0.2829878f, -0.3652127f, -0.0310951f, -0.4842979f, 0.2085868f, -0.1138447f, 0.4645096f, 0.1717865f },
    { 0.4330912f, 0.0458624f, -0.3395609f, -0.4278761f, -0.2503952f, 0.2576729f, -0.0860327f, -0.2423603f },
    { -1.1837404f, -0.1152610f, 1.2348459f, 0.5015406f, 0.1264102f, 1.5018986f, -0.3767996f, -0.0773123f },
};
static const float MED_MODEL_B1[8] = { 0.2007368f, 0.3959286f, 0.2901784f, -0.1975797f, 0.5520749f, 0.0977783f, 0.1531821f, -0.0312921f };

static const float MED_MODEL_W2[3][8] = {
    { -0.5190556f, -0.5501945f, -1.1965340f, -0.3584017f, -1.1140378f, -0.4840864f, -0.4945544f, 1.4390474f },
    { 0.8388919f, -0.8306615f, 0.6578010f, -1.0717773f, -1.4179983f, 0.4679249f, 0.8868090f, -0.4293756f },
    { -0.7625918f, 0.6380841f, -0.9320360f, 0.2079011f, 1.1043834f, -0.2197427f, -0.1245399f, -0.9183251f },
};
static const float MED_MODEL_B2[3] = { -0.1427305f, -0.0720129f, 0.2147434f };

#endif /* MEDVAULT_MODEL_WEIGHTS_H */
